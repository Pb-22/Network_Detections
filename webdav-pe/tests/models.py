"""Inert PE headers and Internet checksums for constructed test traffic."""
import struct

def checksum(data):
    if len(data) % 2:
        data += b'\0'
    value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535

def pe_model(arch='x86', overlay=0):
    machine, magic, optional = {'x86': (0x14c, 0x10b, 224),
                                'x64': (0x8664, 0x20b, 240),
                                'arm64': (0xaa64, 0x20b, 240)}[arch]
    data = bytearray(1024 + overlay)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 60, 128)
    data[128:132] = b'PE\0\0'
    struct.pack_into('<HH', data, 132, machine, 1)
    struct.pack_into('<H', data, 148, optional)
    struct.pack_into('<H', data, 152, magic)
    struct.pack_into('<I', data, 152 + 36, 512)  # FileAlignment
    struct.pack_into('<I', data, 152 + 60, 512)  # SizeOfHeaders
    fixed = 96 if arch == 'x86' else 112
    struct.pack_into('<I', data, 152 + fixed - 4, 16)
    section = 152 + optional
    data[section:section + 8] = b'.model\0\0'
    struct.pack_into('<II', data, section + 16, 512, 512)
    # No entry point, executable section characteristics, instructions or DOS stub.
    return bytes(data)

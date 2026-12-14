#!/usr/bin/env python3
# Version: 2026-12-14-d
# SPDX-License-Identifier: GPL-3.0-only
# CYKB protocol and package format based on pok3rtool by the pok3r-custom contributors:
# https://github.com/pok3r-custom/pok3rtool (GPL-3.0). Adapted for DKON1887.
# Modified 2026-12-14 with assistance from OpenAI GPT-6.2.
"""Downgrade a supported Ducky DKON1887 to V1.00.07 on Linux; optionally reinstall for testing."""

import argparse
import ctypes as C
import ctypes.util
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import struct
import sys
import termios
import time
import urllib.request

URL = ('https://cdn.shopify.com/s/files/1/0728/4382/1295/files/'
       'One2_TKL_NL_V1.00.07_295.exe?v=1744793115')
FILENAME = 'One2_TKL_NL_V1.00.07_295.exe'
EXE_SIZE = 3044972
EXE_SHA = '8207da457e358eeef6545706df3dbc9f73d80544c2410c66b01af7ff79fa80b1'
META_SHA = '3a695a929c1e7322b286ca92ebe033dc425fa6bf73e9bf1df6239e5533740f10'
FACTORY_SHA = '46a87aed812c9eacb20b3f6161cdbaa613cf5bfbb61d6e4e29167e269e39245d'
CORRECTED_SHA = 'c8ae2994a581378eb27e30a9bf5c9088cb6125e5347453bb2bfd98c56c704f41'
LAYOUTS = {
    'US': (30700, '3b78c697e0ed646c1d84dc450dd52bff70fe5a0f54050fbd62db4ab1bd25464c', 0x42ce9344),
    'EU': (30708, '1127d47356e10030daa924d15a0672871aabde82932db1abbe22fba5933be4d1', 0xa8e9dbf1),
}
VID, APP, BOOT = 0x04d9, 0x0295, 0x1295
INTERFACE, OFFSET, ERASE_SIZE = 1, 0x200, 0x1ce00
REPORT = bytes.fromhex('0600ff0901a1010902150026ff007508954081020903150026ff00750895409102c0')
BOOT_INFO = bytes.fromhex('0400000000000000d904951200000404ffffffff01000000ffffffffe00000000002e70000024b423032393500000000ffffffff')
SYSFS = Path('/sys/bus/usb/devices')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    data = bytearray(data)
    for i in range(4, len(data), 5):
        data[i - 4], data[i] = data[i], data[i - 4]
    for i in range(1, len(data), 2):
        data[i - 1], data[i] = data[i], data[i - 1]
    return bytes((((v - 7) << 4) + (v >> 4)) & 255 for v in data)


def package(raw, layout):
    require(len(raw) == EXE_SIZE and sha(raw) == EXE_SHA, 'Unexpected firmware package: refusing to proceed.')
    header = decode(raw[-0xb24:])
    require(header[-11:-3] == b'.maaV102', 'Unknown package format.')
    pos = len(raw) - 0xb24 - sum(n + 180 for n, _, _ in LAYOUTS.values())
    for index, (name, (size, digest, checksum)) in enumerate(LAYOUTS.items()):
        off = 0x848 + index * 0x50
        require(struct.unpack_from('<II', header, off) == (size, 180), 'Invalid image sizes.')
        require(header[off+8:off+0x44].decode('utf-16le').rstrip('\0') == name + ' Layout', 'Invalid layout.')
        image = decode(raw[pos:pos+size])
        meta = decode(raw[pos+size:pos+size+180])
        require(sha(image) == digest and sha(meta) == META_SHA, 'Image or metadata hash mismatch.')
        require(sum(x[0] for x in struct.iter_unpack('<I', image)) & 0xffffffff == checksum, 'Image checksum mismatch.')
        if name == layout:
            selected = image, meta, checksum
        pos += size + 180
    require(pos == len(raw) - 0xb24, 'Invalid package boundaries.')
    return selected


def corrected_metadata(original, meta):
    require(len(original) == 480 and sha(original) == FACTORY_SHA,
            'Factory metadata differs from the tested V1.01.01 device; refusing to erase.')
    result = bytearray(original[:180])
    result[:30] = meta[:30]
    result[0x7c:0x80] = meta[0x7c:0x80]
    require(sha(result) == CORRECTED_SHA, 'Corrected metadata differs from tested recovery.')
    return bytes(result)


def fetch(path):
    if path is not None:
        return path.read_bytes()
    print('Downloading official Ducky firmware...', flush=True)
    with urllib.request.urlopen(URL, timeout=30) as response:
        return response.read(EXE_SIZE + 1)


def scan():
    result = []
    for path in SYSFS.iterdir():
        try:
            vid = int((path / 'idVendor').read_text(), 16)
            pid = int((path / 'idProduct').read_text(), 16)
            if vid == VID and pid in (APP, BOOT):
                result.append((path.name, pid, int((path/'busnum').read_text()), int((path/'devnum').read_text())))
        except FileNotFoundError:
            continue
    return result


def endpoints(port):
    path = SYSFS / (port + ':1.1')
    require(int((path/'bInterfaceClass').read_text(), 16) == 3, 'Unexpected interface class.')
    require(int((path/'bAlternateSetting').read_text(), 16) == 0, 'Unexpected alternate setting.')
    addresses = []
    for ep in path.glob('ep_*'):
        require(int((ep/'bmAttributes').read_text(), 16) & 3 == 3, 'Unexpected endpoint type.')
        require(int((ep/'wMaxPacketSize').read_text(), 16) == 64, 'Unexpected endpoint packet size.')
        addresses.append(int((ep/'bEndpointAddress').read_text(), 16))
    ins = [a for a in addresses if a & 0x80]
    outs = [a for a in addresses if not a & 0x80]
    require(len(ins) == len(outs) == 1, 'Expected exactly two interrupt endpoints.')
    return ins[0], outs[0]


@contextmanager
def quiet_terminal_input():
    """Hide unsolicited keystrokes while the keyboard is being reset/flashed."""
    if not sys.stdin.isatty():
        yield
        return
    fd = sys.stdin.fileno()
    original = termios.tcgetattr(fd)
    quiet = original.copy()
    quiet[3] &= ~(termios.ECHO | termios.ECHONL)
    termios.tcsetattr(fd, termios.TCSANOW, quiet)
    try:
        yield
    finally:
        # Discard queued keystrokes before returning control to the shell.
        termios.tcsetattr(fd, termios.TCSAFLUSH, original)


class USBError(RuntimeError):
    def __init__(self, code, operation):
        self.code = code
        super().__init__(f'{operation}: libusb error {code}')


class LibUSB:
    def __init__(self):
        name = ctypes.util.find_library('usb-1.0')
        require(name, 'libusb-1.0 is required (install your distribution’s libusb package).')
        self.lib = C.CDLL(name)
        ptr, integer, uint, byte, short = C.c_void_p, C.c_int, C.c_uint, C.c_ubyte, C.c_uint16
        signatures = {
            'init': (integer, C.POINTER(ptr)), 'exit': (None, ptr),
            'get_device_list': (C.c_ssize_t, ptr, C.POINTER(C.POINTER(ptr))),
            'free_device_list': (None, C.POINTER(ptr), integer),
            'open': (integer, ptr, C.POINTER(ptr)), 'close': (None, ptr),
            'get_device': (ptr, ptr), 'get_bus_number': (byte, ptr), 'get_device_address': (byte, ptr),
            'set_auto_detach_kernel_driver': (integer, ptr, integer),
            'claim_interface': (integer, ptr, integer), 'release_interface': (integer, ptr, integer),
            'get_configuration': (integer, ptr, C.POINTER(integer)),
            'control_transfer': (integer, ptr, byte, byte, short, short, C.POINTER(byte), short, uint),
            'interrupt_transfer': (integer, ptr, byte, C.POINTER(byte), integer, C.POINTER(integer), uint),
        }
        for name, (restype, *args) in signatures.items():
            fn = getattr(self.lib, 'libusb_' + name)
            fn.restype, fn.argtypes = restype, args
            setattr(self, name, fn)
        self.context = ptr()
        self.check(self.init(C.byref(self.context)), 'Initialize libusb')

    def refresh(self):
        # No device handles may be open when replacing the context.
        if self.context.value:
            self.exit(self.context)
        self.context = C.c_void_p()
        self.check(self.init(C.byref(self.context)), 'Reinitialize libusb')

    def open_at(self, bus, address):
        devices = C.POINTER(C.c_void_p)()
        count = self.check(self.get_device_list(self.context, C.byref(devices)), 'Enumerate libusb devices')
        try:
            for i in range(count):
                dev = devices[i]
                if (self.get_bus_number(dev), self.get_device_address(dev)) == (bus, address):
                    handle = C.c_void_p()
                    self.check(self.open(dev, C.byref(handle)), f'Open USB device {bus}:{address}')
                    return handle
            raise USBError(-5, f'USB device {bus}:{address} not yet visible to libusb')
        finally:
            self.free_device_list(devices, 1)

    @staticmethod
    def check(code, operation):
        if code < 0:
            raise USBError(code, operation)
        return code

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.context.value:
            self.exit(self.context)
            self.context = C.c_void_p()


class Device:
    def __init__(self, usb, record):
        self.usb = usb
        self.port, self.pid, bus, address = record
        self.ep_in, self.ep_out = endpoints(self.port)
        self.handle = usb.open_at(bus, address)
        self.claimed = False
        try:
            dev = usb.get_device(self.handle)
            require((usb.get_bus_number(dev), usb.get_device_address(dev)) == (bus, address), 'Device changed during detection.')
            require(record in scan(), 'Device identity changed during open.')
            configuration = C.c_int()
            usb.check(usb.get_configuration(self.handle, C.byref(configuration)), 'Get configuration')
            require(configuration.value == 1, 'Unexpected USB configuration.')
            usb.check(usb.set_auto_detach_kernel_driver(self.handle, 1), 'Enable driver detach')
            usb.check(usb.claim_interface(self.handle, INTERFACE), 'Claim programming interface')
            self.claimed = True
            desc = (C.c_ubyte * 4096)()
            length = usb.check(usb.control_transfer(self.handle, 0x81, 6, 0x2200, INTERFACE, desc, len(desc), 500), 'Read report descriptor')
            require(bytes(desc[:length]) == REPORT, 'Unexpected programming interface descriptor.')
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle:
            if self.claimed:
                self.usb.release_interface(self.handle, INTERFACE)
            self.usb.close(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def transfer(self, endpoint, data):
        buf = (C.c_ubyte * 64).from_buffer_copy(data)
        count = C.c_int()
        self.usb.check(self.usb.interrupt_transfer(self.handle, endpoint, buf, 64, C.byref(count), 500), 'Interrupt transfer')
        require(count.value == 64, 'Short USB transfer.')
        return bytes(buf)

    def send(self, command, sub, data=b''):
        require(len(data) <= 60, 'Oversized command.')
        self.transfer(self.ep_out, (struct.pack('<BBH', command, sub, 0) + data).ljust(64, b'\0'))

    def receive(self, command, sub):
        response = self.transfer(self.ep_in, bytes(64))
        require(response[:4] == struct.pack('<BBH', command, sub, 0), 'Unexpected device response: ' + response[:4].hex())
        return response[4:]

    def query(self, command, sub, data=b''):
        self.send(command, sub, data)
        return self.receive(command, sub)

    def verify_identity(self):
        require(self.query(0x12, 0)[:52] == BOOT_INFO, 'Unknown bootloader or flash geometry.')
        require(self.query(0x12, 1)[:4] == bytes.fromhex('04000200'), 'Unknown application geometry.')
        require((self.query(0x12, 2)[0] == 0) == (self.pid == BOOT), 'Device mode mismatch.')

    def metadata(self):
        return b''.join(self.query(0x12, 0x20+i) for i in range(8))

    def checksum(self, length):
        self.send(0x1d, 1, struct.pack('<II', OFFSET, length))
        time.sleep(0.1)
        return struct.unpack_from('<I', self.receive(0x1d, 1))[0]

    def erase(self):
        self.send(0x1d, 0, struct.pack('<II', 0, ERASE_SIZE))
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            time.sleep(0.5)
            try:
                self.receive(0x1d, 0)
                return
            except USBError as exc:
                if exc.code != -7:  # LIBUSB_ERROR_TIMEOUT
                    raise
        raise RuntimeError('Erase response timed out.')

    def write(self, address, data):
        require((address == OFFSET and len(data) in (30700, 30708)) or
                (address == 0 and len(data) == 180), 'Unexpected write range.')
        self.query(0x1e, 1, struct.pack('<I', address))
        require(struct.unpack_from('<I', self.query(0x1e, 0, b'\xff'*4))[0] == address, 'Write address mismatch.')
        for offset in range(0, len(data), 52):
            block = data[offset:offset+52]
            self.send(0x1f, len(block), block)
            end = struct.unpack_from('<I', self.receive(0x1e, 2))[0]
            require(end == address + offset + len(block), 'Write acknowledgement address mismatch.')
            if (offset // 52) % 100 == 0 or offset + len(block) == len(data):
                print(f'  {offset+len(block)}/{len(data)} bytes', flush=True)

    def reset(self, pid):
        self.send(0x11, 0 if pid == BOOT else 1)


@contextmanager
def reconnect(usb, port, pid):
    """After a reset, wait for the same port AND a usable programming interface."""
    deadline = time.monotonic() + 20
    last_error = None
    dev = None
    print(f'Waiting for 04d9:{pid:04x} to become accessible...', flush=True)
    while time.monotonic() < deadline:
        devices = scan()
        require(len(devices) <= 1, 'Multiple DKON1887 devices connected.')
        if devices and devices[0][:2] == (port, pid):
            try:
                usb.refresh()
                dev = Device(usb, devices[0])
            except FileNotFoundError as exc:
                last_error = exc  # sysfs interface still being created
            except USBError as exc:
                if exc.code not in (-1, -3, -4, -5, -6, -7):
                    raise
                last_error = exc
            else:
                break
        time.sleep(0.25)
    if dev is None:
        detail = f' Last error: {last_error}' if last_error else ''
        raise RuntimeError(f'Keyboard did not become accessible as 04d9:{pid:04x}.{detail}')
    with dev:
        yield dev


def probe(usb):
    """Check a known device's bootloader round trip without any flash writes."""
    records = scan()
    require(len(records) == 1, 'Connect exactly one DKON1887 keyboard.')
    record = records[0]
    port = record[0]
    with Device(usb, record) as dev:
        dev.verify_identity()
        original = dev.metadata()
        require(sha(original) == FACTORY_SHA or
                (sha(original[:180]) == CORRECTED_SHA and original[180:] == b'\xff'*300),
                'Unknown metadata; refusing to reset device.')
        print(f'Initial device: 04d9:{dev.pid:04x}; metadata verified.', flush=True)
        if dev.pid != BOOT:
            dev.reset(BOOT)
    with reconnect(usb, port, BOOT) as dev:
        dev.verify_identity()
        require(dev.metadata() == original, 'Metadata changed after entering bootloader.')
        print('Bootloader communication verified. Returning to application mode.', flush=True)
        dev.reset(APP)
    with reconnect(usb, port, APP) as dev:
        dev.verify_identity()
        require(dev.metadata() == original, 'Metadata changed after restart.')
    print('SUCCESS: normal application mode; no flash erase or write performed.', flush=True)


def flash(usb, image, package_meta, checksum, layout, *, reinstall=False):
    with ExitStack() as terminal:
        records = scan()
        require(len(records) == 1, 'Connect exactly one DKON1887 keyboard.')
        record = records[0]
        port = record[0]
        with Device(usb, record) as dev:
            dev.verify_identity()
            original = dev.metadata()
            already_corrected = (len(original) == 480 and sha(original[:180]) == CORRECTED_SHA
                                 and original[180:] == b'\xff'*300)
            if reinstall:
                require(dev.pid == APP, 'Reinstall requires a working keyboard in application mode.')
                require(already_corrected, 'Reinstall requires the exact tested V1.00.07 metadata.')
                corrected = original[:180]
                source_version = 'V1.00.07'
            else:
                require(not already_corrected, 'Already running the tested V1.00.07 metadata; use --reinstall only for deliberate testing.')
                corrected = corrected_metadata(original, package_meta)
                source_version = 'V1.01.01'
            action = 'reinstall' if reinstall else 'downgrade'
            print(f'DKON1887: {source_version} → V1.00.07 ({layout}).')
            print('Original firmware cannot be backed up. A failed flash can leave the keyboard unusable.')
            if input(f'Type YES to {action}, or anything else to cancel: ') != 'YES':
                print('Cancelled. No flash writes performed.')
                return
            backup = Path(f'dkon1887-{source_version}-metadata-{time.time_ns()}.bin')
            with backup.open('xb') as f:
                f.write(original)
                f.flush()
                os.fsync(f.fileno())
            print(f'Metadata saved (not a firmware backup): {backup}', flush=True)
            terminal.enter_context(quiet_terminal_input())
            if dev.pid != BOOT:
                print('Switching keyboard to bootloader mode...', flush=True)
                dev.reset(BOOT)
        with reconnect(usb, port, BOOT) as dev:
            dev.verify_identity()
            require(dev.metadata() == original, 'Metadata changed after entering bootloader.')
            existing_checksum = dev.checksum(len(image))
            print(f'Bootloader checksum query: 0x{existing_checksum:08x}', flush=True)
            # Do not use reinstall to switch layouts or repair an unknown image.
            # A checksum mismatch is detected before any erase or write.
            if reinstall and existing_checksum != checksum:
                print('Installed firmware does not match the selected image; returning to application mode without writing.', flush=True)
                dev.reset(APP)
            else:
                print('Erasing application region. Do not disconnect the keyboard.', flush=True)
                dev.erase()
                require(dev.metadata() == b'\xff'*480, 'Metadata page was not erased.')
                print('Writing firmware...', flush=True)
                dev.write(OFFSET, image)
                require(dev.checksum(len(image)) == checksum, 'Firmware checksum mismatch.')
                print('Writing corrected metadata...', flush=True)
                dev.write(0, corrected)
                require(dev.metadata() == corrected.ljust(480, b'\xff'), 'Metadata readback mismatch.')
                require(dev.checksum(len(image)) == checksum, 'Firmware checksum changed.')
                print('Firmware and metadata verified; restarting keyboard.', flush=True)
                dev.reset(APP)
        with reconnect(usb, port, APP) as dev:
            dev.verify_identity()
            require(dev.metadata() == corrected.ljust(480, b'\xff'), 'Unexpected metadata after restart.')
        if reinstall and existing_checksum != checksum:
            raise RuntimeError('Selected layout checksum does not match installed firmware. Application restored; no flash writes performed.')
        print('SUCCESS: V1.00.07 is running in normal application mode. Test the keys.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--layout', choices=LAYOUTS, help='Physical layout; prompted if omitted.')
    parser.add_argument('--firmware', type=Path, help='Use a local official updater instead of downloading.')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--inspect', action='store_true', help='Verify package only, without accessing hardware.')
    mode.add_argument('--check', action='store_true', help='Read device identity and metadata without resetting or flashing.')
    mode.add_argument('--probe', action='store_true', help='Test bootloader entry/exit without erasing or writing flash.')
    mode.add_argument('--reinstall', action='store_true', help='Reinstall the same V1.00.07 image on a previously downgraded, working device (erases flash).')
    args = parser.parse_args()
    if not args.inspect:
        require(sys.platform.startswith('linux') and os.geteuid() == 0, 'Run on Linux using sudo.')
    if args.probe:
        with quiet_terminal_input(), LibUSB() as usb:
            probe(usb)
        return
    if args.check:
        records = scan()
        require(len(records) == 1, 'Connect exactly one DKON1887 keyboard.')
        with LibUSB() as usb, Device(usb, records[0]) as dev:
            dev.verify_identity()
            meta = dev.metadata()
            if sha(meta) == FACTORY_SHA:
                version = 'V1.01.01 (matching factory metadata)'
            elif sha(meta[:180]) == CORRECTED_SHA and meta[180:] == b'\xff'*300:
                version = 'V1.00.07 (matching corrected metadata)'
            else:
                version = 'Unknown metadata format; downgrade not supported'
            print(f'DKON1887 04d9:{dev.pid:04x}: {version}. No flash writes performed.')
        return
    layout = args.layout
    if layout is None:
        print('US: horizontal Enter, long left Shift\nEU: tall Enter, short left Shift')
        layout = input('Physical layout (US/EU): ').strip().upper()
        require(layout in LAYOUTS, 'Choose US or EU.')
    image, meta, checksum = package(fetch(args.firmware), layout)
    print(f'Verified official V1.00.07 package: {layout}, {len(image)} bytes, checksum 0x{checksum:08x}.')
    if not args.inspect:
        with LibUSB() as usb:
            flash(usb, image, meta, checksum, layout, reinstall=args.reinstall)


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print(f'\nStopped: {exc}\nIf flashing had started, do not blindly retry or unplug the keyboard. Keep the output and seek recovery advice.', file=sys.stderr)
        sys.exit(1)

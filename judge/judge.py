"""Windows judges what this branch writes to a disk that Windows itself formatted.

Windows makes the disk and puts files on it, the engine changes it, then two judges that
are not us look at the result: chkdsk, and every file's SHA-256 read by Windows' own driver.

Elevated Windows only:  python judge.py <stand.exe> <scenario> [cluster size; for cut: operations in one go] [sector size] [lock]
With a lock, XtsAes128 or another way of Enable-BitLocker, and `whole` after it for all of the disk and not only what is in use,
Windows locks the disk before the engine works with it, and unlocks it afterwards.
Exit 0: everything was written and nothing is damaged. 1: the engine refused to write
something. 2: damage. 3: the judge itself failed. The last line says which.
"""
import hashlib, os, random, re, shutil, struct, subprocess as sp, sys

W = os.path.join(os.environ.get('RUNNER_TEMP', 'C:\\'), 'judge')
IMG, SRC = os.path.join(W, 'disk.vhd'), os.path.join(W, 'src')
SECTOR = 512
LOCK, PASSWORD = '', 'only-for-this-disk-й1'  # the disk is thrown away right here
R = random.Random(20261224)


def run(*a, **k):
    return sp.run(a, capture_output=True, text=True, encoding='utf-8', errors='replace', **k)


def diskpart(*lines):
    p = os.path.join(W, 'dp.txt')
    open(p, 'w').write('\n'.join(lines))
    r = run('diskpart', '/s', p)
    assert r.returncode == 0, r.stdout


def attach(access):
    ps = (f"$d = Mount-DiskImage -ImagePath '{IMG}' -Access {access} -PassThru | Get-DiskImage | Get-Disk;"
          "foreach ($i in 1..40) { $l = ($d | Get-Partition | Get-Volume).DriveLetter; if ($l) { $l; break }; Start-Sleep -m 250 }")
    r = run('powershell', '-NoProfile', '-Command', ps)
    assert r.stdout.strip(), 'Windows did not open the volume: ' + r.stdout + r.stderr
    v = r.stdout.strip()[0] + ':'
    if 'STAND_SECRET' in os.environ:
        r = power(f"(Unlock-BitLocker -MountPoint {v} -Password $p).LockStatus")
        assert r.stdout.strip() == 'Unlocked', 'Windows did not unlock it: ' + r.stdout + r.stderr
    return v


def power(what):
    os.environ['PASSWORD'] = PASSWORD
    return run('pwsh', '-NoProfile', '-Command', "$ErrorActionPreference = 'Stop'; $p = ConvertTo-SecureString $env:PASSWORD -AsPlainText -Force; " + what)


def lock():
    """Windows locks the disk with a password."""
    v, (how, *whole) = attach('ReadWrite'), LOCK.split()
    r = power(f"Start-Service BDESVC; $null = Enable-BitLocker -MountPoint {v} -EncryptionMethod {how} -UsedSpaceOnly:${not whole} -SkipHardwareTest -PasswordProtector -Password $p -WarningAction SilentlyContinue;"
              f"foreach ($i in 1..600) {{ if ((Get-BitLockerVolume {v}).VolumeStatus -eq 'FullyEncrypted') {{ break }}; Start-Sleep 1 }}; $b = Get-BitLockerVolume {v}; \"$($b.VolumeStatus) $($b.EncryptionMethod)\"")
    print('the lock:', r.stdout.strip(), r.stderr.strip()[:300]); assert r.stdout.strip() == f'FullyEncrypted {how}', 'not locked'
    detach()
    with open(IMG, 'rb') as f: f.seek(0 if SECTOR == 512 else first_block()); m = f.read(512)
    os.environ |= {'STAND_SECRET': PASSWORD, 'STAND_LENGTH': str(struct.unpack('<I', m[458:462])[0] * SECTOR)}


def own(off):
    """What BitLocker keeps for itself: its boot sector and the copies of its records, where the keys are."""
    with open(IMG, 'rb') as f:
        f.seek(off); b = [f.read(8192)]
        assert b[0][3:11] == b'-FVE-FS-', 'the disk is not locked'
        for at in struct.unpack('<3Q', b[0][176:200]): f.seek(off + at); b.append(f.read(65536))
    return b


def detach():
    r = run('powershell', '-NoProfile', '-Command', f"Dismount-DiskImage -ImagePath '{IMG}'")
    assert r.returncode == 0, r.stderr


def problems(chkdsk):
    """What chkdsk says, without its progress."""
    lines = [x.strip() for x in chkdsk.stdout.replace('\r', '\n').splitlines()]
    dull = ('Progress:', 'Phase duration', 'Total duration', 'Stage ', 'The type of', 'Volume label', 'WARNING', 'Running CHKDSK')
    return '\n'.join(dict.fromkeys(x for x in lines if x and not x.startswith(dull) and 'processed' not in x and 'KB ' not in x and 'allocation unit' not in x))[:1500]


def digest(p):
    try:
        with open(p, 'rb') as f:
            return hashlib.file_digest(f, 'sha256').hexdigest()
    except OSError as x:
        return f'not readable: {x}'


def tree(root):
    out = {}
    def fail(e): raise e  # a folder that does not open must not be left out in silence
    for d, ds, fs in os.walk(root, onerror=fail):
        ds[:] = [x for x in ds if x not in ('System Volume Information', '$RECYCLE.BIN')]
        for f in fs:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root).replace('\\', '/')] = digest(p)
    return out


def files(sub, sizes, name):
    d = os.path.join(SRC, sub)
    os.makedirs(d, exist_ok=True)
    for i, n in enumerate(sizes):
        with open(os.path.join(d, name.format(i)), 'wb') as f:
            for i in range(0, n, 1 << 26): f.write(R.randbytes(min(n - i, 1 << 26)))
    return d


def new_disk(cluster, mb, count=60, largest=200_000, short=False, stand=None):
    """Windows formats the disk, or `stand` does over what Windows made, and Windows writes the first files."""
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(SRC)
    if SECTOR != 512: create_vhdx(mb)
    diskpart(*[f'create vdisk file="{IMG}" maximum={mb} type=fixed'] * (SECTOR == 512), f'select vdisk file="{IMG}"', 'attach vdisk',
             'convert mbr', 'create partition primary', f'format fs={'exfat' if stand else 'ntfs'} unit={cluster} label=JUDGE quick', 'assign')
    detach()
    if stand:
        start, sectors = struct.unpack('<II', open(IMG, 'rb').read(512)[454:462])
        r = run(stand, 'format', IMG, str(start * 512), str(sectors * 512), 'Наш диск')
        assert r.returncode == 0, r.stderr
    v = attach('ReadWrite')
    if short: assert run('fsutil', '8dot3name', 'set', v, '0').returncode == 0, 'short names'
    shutil.copytree(files('win', [R.randrange(largest) for _ in range(count)], 'Из Windows {:03}.bin'), v + '\\Windows')
    detach()
    base = 0 if SECTOR == 512 else first_block()
    with open(IMG, 'rb') as f:
        f.seek(base); mbr = f.read(512)
        off = base + struct.unpack('<I', mbr[454:458])[0] * SECTOR
        f.seek(off); boot = f.read(16)
    assert boot[3:7] == b'NTFS' and struct.unpack('<H', boot[11:13])[0] == SECTOR, f'not the disk we asked for: {boot}'
    if LOCK: lock()
    return off


def create_vhdx(mb):
    """A disk with sectors of another size; diskpart cannot make one. The parameters are CREATE_VIRTUAL_DISK_PARAMETERS of version 2."""
    import ctypes, uuid
    kind = struct.pack('<I16s', 3, uuid.UUID('EC984AEC-A0F9-47e9-901F-71415A66345B').bytes_le)  # VHDX, by Microsoft
    how = struct.pack('<I20xQIII', 2, mb << 20, 0, SECTOR, SECTOR).ljust(256, b'\0')
    handle = ctypes.c_void_p()
    r = ctypes.windll.virtdisk.CreateVirtualDisk(kind, IMG, 0, None, 1, 0, how, None, ctypes.byref(handle))  # 1: all the space at once
    assert r == 0, f'CreateVirtualDisk: {r}'
    ctypes.windll.kernel32.CloseHandle(handle)


def first_block():
    """Where in the file of a VHDX the disk itself lies, all of it in a row."""
    import uuid
    with open(IMG, 'rb') as f:
        f.seek(192 << 10); regions = f.read(1 << 16)
        i = regions.index(uuid.UUID('2DC27766-F623-4200-9D64-115E9BFD4A08').bytes_le)
        f.seek(struct.unpack('<Q', regions[i + 16:i + 24])[0])
        blocks = [x[0] for x in struct.iter_unpack('<Q', f.read(4096)) if x[0] & 7 == 6]
    step = {b - a for a, b in zip(blocks, blocks[1:])}
    assert blocks and len(step) < 2, f'the disk is in several pieces: {step}'
    return blocks[0] >> 20 << 20


class Work:
    """What to do with the disk, done in one go through the layer, as Finder will."""
    no = 0  # so many operations have to be refused

    def __init__(self, off):
        self.off, self.lines, self.model = off, [], want(os.path.join(SRC, 'win'), 'Windows')
        # What Windows wrote has to be somewhere on the disk, unless it was removed.
        self.old, self.gone = set(self.model.values()), set()

    def __call__(self, *line):
        self.lines.append('\t'.join(line))

    def put(self, d, dst):
        self('tree', d, '/' + dst)
        self.model |= want(d, dst)

    def mv(self, a, b):
        self('mv', '/' + a, '/' + b)
        self.model[b] = self.model.pop(a)

    def rm(self, a):
        self('rm', '/' + a)
        self.gone.add(self.model.pop(a))

    def run(self, stand, *more):
        p = os.path.join(W, 'script.txt')
        open(p, 'w', encoding='utf-8').write('\n'.join(self.lines))
        was = own(self.off) if LOCK else None
        r = run(stand, 'run', IMG, str(self.off), p, '--sync', 'none', *more)
        assert r.returncode in (0, 1), r.stderr
        if LOCK and own(self.off) != was: print('VERDICT: DAMAGE, what BitLocker keeps for itself was written'); sys.exit(2)
        refused = r.stderr.splitlines()
        # A copy that was refused in the middle leaves a part of the file; Finder removes it.
        # A folder that was refused takes everything in it along.
        no = [x[len('refused: /'):].split(': ')[0] for x in refused if x.startswith('refused: /')]
        for k in [k for k in self.model if any(k == n or k.startswith(n + '/') for n in no)]: self.model[k] = None
        print('the engine:', r.stdout.strip())
        for x in refused[:4 + 2 * self.no]: print('  ' + x[:300])
        return len(refused) - self.no


# Every scenario says what to do; the work itself keeps the files that must be there afterwards.
def want(d, dst):
    return {f'{dst}/{k}': v for k, v in tree(d).items()}


def s_tree(w):
    d = files('t', [R.choice([0, 1, 700, 4096, 70_000, 900_000]) for _ in range(150)], 'Файл Ёж № {:03}.dat')
    files('t/глубже/ещё глубже', [R.randrange(3_000_000) for _ in range(40)], '日本 ' + 'д' * 110 + ' {:03}')
    w.put(d, 'Дерево')


def s_ops(w):
    s_tree(w)
    names = sorted(k for k in w.model if k.startswith('Windows/'))
    for k in names[:20]: w.mv(k, k.replace('Из Windows', 'Новое имя'))
    for k in names[20:40]: w.rm(k)
    # Over another file: in the same folder, by a name of another length, and in another folder.
    for a, b in ((41, 'Windows/Из Windows 042.bin'), (43, 'Windows/Из Windows 044.bin')):
        k = f'Windows/Из Windows {a:03}.bin'
        w.gone.add(w.model.pop(b))
        w.mv(k, b)
    # Folders that lose every file, by removal and by a move; one of them gets a new one.
    for i, name in enumerate(('Опустевшая', 'Опустевшая и снова нет', 'Разъехавшаяся')):
        w.put(files(f'o{i}', [R.randrange(9000) for _ in range(14)], 'Файл с именем подлиннее {:02}.txt'), name)
        for k in [k for k in w.model if k.startswith(name + '/')]:
            if i < 2: w.rm(k)
            else: w.mv(k, 'Windows/приехал ' + k.split('/')[1])
    d = files('o', [777], 'x')
    w.empty = ['Опустевшая', 'Разъехавшаяся']
    w('put', os.path.join(d, 'x'), '/Опустевшая и снова нет/новый.txt')
    w.model['Опустевшая и снова нет/новый.txt'] = digest(os.path.join(d, 'x'))
    w('mkdir', '/Другая')
    w.mv('Windows/Из Windows 045.bin', 'Другая/замена с длинным именем.bin')
    w.gone.add(w.model.pop('Другая/замена с длинным именем.bin'))
    w.mv('Windows/Из Windows 046.bin', 'Другая/замена с длинным именем.bin')
    w.mv('Windows/Из Windows 047.bin', 'Windows/x')
    w.gone.add(w.model.pop('Windows/x'))
    w.mv('Windows/Из Windows 048.bin', 'Windows/x')
    w('mkdir', '/Новая')
    w('mkdir', '/Новая/внутри')
    w.mv(names[40], 'Новая/внутри/перенесён.bin')
    w('mv', '/Новая/внутри', '/Папка')
    w.model['Папка/перенесён.bin'] = w.model.pop('Новая/внутри/перенесён.bin')
    d = files('e', [5_000_000, 12_345], '{}')
    big, bit = (bytearray(open(os.path.join(d, x), 'rb').read()) for x in '01')
    w('put', os.path.join(d, '0'), '/правка.bin')
    w('patch', '/правка.bin', '1234567', os.path.join(d, '1')); big[1234567:1234567 + len(bit)] = bit
    w('patch', '/правка.bin', '6000000', os.path.join(d, '1')); big += bytes(1_000_000) + bit
    w('cut', '/правка.bin', '3000001')
    w.model['правка.bin'] = hashlib.sha256(big[:3_000_001]).hexdigest()


def holes(w, name, count):
    """Files with names of any length, and neighbours among them removed: no block of the list may stay empty."""
    d = os.path.join(SRC, 'h' + str(len(w.lines)))
    os.makedirs(d)
    for i in range(count):
        with open(os.path.join(d, R.choice('абвгдеИ') + R.choice('абвгдез') + f'{i:04}' + 'я' * R.choice([0, 3, 10, 60, 120])), 'wb') as f: f.write(R.randbytes(R.randrange(20, 700)))
    if name == 'Windows':
        for f in sorted(os.listdir(d)): w('put', os.path.join(d, f), f'/{name}/{f}')
        w.model |= want(d, name)
    else: w.put(d, name)
    # The files Windows has written stay, the lists of files that must not be lost begin with them.
    left = sorted([k for k, v in w.model.items() if k.startswith(name + '/') and v not in w.old])
    for _ in range(R.randrange(3, 9)):
        at = R.randrange(len(left))
        for k in left[at:at + R.randrange(5, 50)]: w.rm(k)
        left = [k for k in left if k in w.model]
        if not left: break


def s_holes(w):
    for q in range(14): holes(w, f'Дыры {q}' + 'д' * R.choice([0, 0, 60]), R.randrange(20, 260))


def s_short(w):
    """Windows gave every file a second, short name (8.3), as it does on many disks."""
    # Another link of such a file, in the same folder: made and removed, made and left alone, renamed.
    for i in (50, 51, 52):
        k = f'Windows/Из Windows {i:03}.bin'
        w('link', '/' + k, f'/Windows/вторая ссылка {i}.bin'); w.model[f'Windows/вторая ссылка {i}.bin'] = w.model[k]
    w('rm', '/Windows/вторая ссылка 50.bin'); del w.model['Windows/вторая ссылка 50.bin']
    w.mv('Windows/вторая ссылка 52.bin', 'Windows/ссылка с другим именем.bin')
    w('rm', '/Windows/Из Windows 052.bin'); del w.model['Windows/Из Windows 052.bin']
    s_ops(w)


def s_folder(w):
    w.put(files('f', [i % 300 * 11 for i in range(10_000)], 'Документ {:05}.txt'), 'Много')


def s_many(w):
    for q in range(160): d = files(f'm/п{q:03}', [40] * 250, 'ф{:04}.txt')
    w.put(os.path.dirname(d), 'Тысячи')


def s_format(w):
    """The disk was formatted by us, not by Windows."""
    s_ops(w)


def s_logbody(w):
    """Our own data lie in the log of Windows, past its two first pages."""
    s_tree(w)


def s_extras(w):
    """What a Mac adds to files: attributes (tags of Finder), marks, links, names Windows does not take, a new label."""
    s_tree(w)
    names = sorted(k for k in w.model if k.startswith('Windows/'))
    d = files('attr', [10, 700, 5000, 200_000], '{}'); bits = [open(os.path.join(d, str(i)), 'rb').read() for i in range(4)]
    w.attrs, w.marks, w.links, w.label = {}, {}, {}, 'Новое имя'
    def attr(k, name, i):
        w('attr', '/' + k, name, os.path.join(SRC, 'attr', str(i))); w.attrs[k, name] = bits[i]
    tags = 'com.apple.metadata:_kMDItemUserTags'
    for i, k in enumerate(names[:24]):
        attr(k, tags, i % 4)
        if i % 3 == 0: attr(k, tags, (i + 1) % 4)
        if i % 4 == 0: attr(k, 'user.note', 0); attr(k, 'user.big', 3)
        if i % 8 == 0: w('noattr', '/' + k, 'user.big'); del w.attrs[k, 'user.big']
    for i in range(30): attr(names[30], f'user.{i}', i % 3)
    attr('Windows', tags, 0)
    for i, k in enumerate(names[40:46]):
        w.marks[k] = 1 + i % 3; w('marks', '/' + k, str(w.marks[k]), '0')
    w('marks', '/' + names[45], '0', '2'); w.marks[names[45]] &= 1
    for name, k in (('ссылка', names[1]), ('Дерево/ссылка: вторая', names[2])):
        to = '../' * name.count('/') + k
        w('symlink', to, '/' + name); w.links[name.replace(':', '\uf022')] = to; w.model[name.replace(':', '\uf022')] = w.model[k]
    odd = files('odd', [1234], 'x')
    w('put', os.path.join(odd, 'x'), '/Отчёт: май?.'); w.model['Отчёт\uf022 май\uf025\uf029'] = digest(os.path.join(odd, 'x'))
    w('label', w.label)


def extras_in_windows(w, v):
    """What of it Windows sees otherwise than it was made. The marks are those of a listing, as in Explorer."""
    import ctypes
    wrong, name = [], ctypes.create_unicode_buffer(261)
    for (k, a), value in w.attrs.items():
        with open(f'{v}\\{k.replace("/", chr(92))}:{a.replace(":", chr(0xf022))}', 'rb') as f:
            if f.read() != value: wrong.append((k, a))
    seen = {f'{d}/{e.name}': e.stat(follow_symlinks=False).st_file_attributes & 3 for d in {k.split('/')[0] for k in w.marks} for e in os.scandir(f'{v}\\{d}')}
    wrong += [(k, n, seen[k]) for k, n in w.marks.items() if seen[k] != n]
    wrong += [(k, os.readlink(f'{v}\\{k}')) for k, to in w.links.items() if os.readlink(f'{v}\\{k}') != to.replace('/', '\\')]
    ctypes.windll.kernel32.GetVolumeInformationW(v + '\\', name, 261, None, None, None, None, 0)
    return wrong + ([('label', name.value)] if name.value != w.label else [])


def s_packed(w):
    """Files only Windows makes: compressed, with holes, encrypted, and compressed the way it compresses its own programs.
    Changing their content in place is refused and leaves them whole; everything else works."""
    text = 'Windows сжимает этот текст. '.encode() * 2500
    def body(n):
        parts = [R.choice([bytes(65536), text[:65536], R.randbytes(65536), text[:30_000] + R.randbytes(35_536)]) for _ in range(n // 65536 + 1)]
        return b''.join(parts)[:n]
    kinds = {'Сжатые': 0x800, 'С дырами': 0x200, 'Шифр': 0x4000, 'Как программы': 0}
    v = attach('ReadWrite')
    print('the filter of such programs:', run('fltmc', 'attach', 'wof', v).stdout.strip())
    for kind, flag in kinds.items():
        d = f'{v}\\{kind}'; os.mkdir(d)
        for how in {'Сжатые': [('compact', '/c', d)], 'Шифр': [('cipher', '/e', d)]}.get(kind, []):
            r = run(*how); assert not r.returncode, r.stdout + r.stderr
        for i in range(16):
            b, p = body([200_000, 1_300_000, 70_001, 4_000_000][i % 4]), f'{d}\\{i:02}.bin'
            if i > 13: b = b[:300 if i == 14 else 0]  # so little lies in the record of the file itself
            with open(p, 'wb') as f:
                if kind == 'С дырами':
                    f.flush(); r = run('fsutil', 'sparse', 'setflag', p); assert not r.returncode, r.stdout
                    b = bytearray(b)
                    for at in range(0, len(b), 131_072): f.seek(at); f.write(b[at:at + 65536]); b[at + 65536:at + 131_072] = bytes(len(b[at + 65536:at + 131_072]))
                    f.truncate(len(b))
                else: f.write(b)
            if kind == 'Как программы': r = run('compact', '/c', '/exe:lzx', p); assert not r.returncode, r.stdout + r.stderr
            assert os.stat(p).st_file_attributes & flag == flag, f'{kind} {i}: not as asked'
            w.model[f'{kind}/{i:02}.bin'] = hashlib.sha256(b).hexdigest()
        shutil.copytree(d, os.path.join(SRC, kind))
    detach()
    # Only now all of it is on the disk, as Windows keeps it.
    v = attach('ReadOnly')
    for kind in kinds:
        all = [f'{v}\\{kind}\\{i:02}.bin' for i in range(14)]
        took, size = sum(map(on_disk, all)), sum(map(os.path.getsize, all))
        print(kind, '- on the disk', took, 'of', size)
        assert took < size * 0.9 or kind == 'Шифр', 'nothing to judge: the files lie there as plain ones'
    detach()
    w.old = set(w.model.values())
    bit = os.path.join(files('bit', [90_000], '{}'), '0')
    new = files('new', [0, 300, 700_000], 'новый {}.bin')
    w('mkdir', '/Другая'); w.attrs, w.marks, w.links, w.label = {}, {}, {}, 'JUDGE'; tags = 'com.apple.metadata:_kMDItemUserTags'
    for k, kind in enumerate(kinds):
        at = lambda i: f'{kind}/{i:02}.bin'
        for i in range(16): w('same', os.path.join(SRC, kind, f'{i:02}.bin'), '/' + at(i))
        w.no += [0, 0, 16, 14][k]  # what is encrypted is not read, however small; so little is not compressed like a program
        for f in sorted(os.listdir(new)): w('put', os.path.join(new, f), f'/{kind}/{f}')
        w.model |= want(new, kind)
        # Refused, and the files stay as they were.
        w('patch', '/' + at(0), '100000', bit); w('patch', '/' + at(1), '1300000', bit); w('patch', '/' + at(2), '9000000', bit)
        w('cut', '/' + at(3), '1000000'); w('cut', '/' + at(4), '5000000'); w('cut', '/' + at(5), '0'); w.no += 6
        w.mv(at(6), at(6)[:-4] + ' другое имя.bin'); w.mv(at(7), f'Другая/{k}.bin'); w.rm(at(8)); w.rm(at(9)); w.rm(at(15))
        w('link', '/' + at(10), f'/Другая/ссылка {k}.bin'); w.model[f'Другая/ссылка {k}.bin'] = w.model[at(10)]
        w('attr', '/' + at(11), tags, bit); w.attrs[at(11), tags] = open(bit, 'rb').read()
        w('marks', '/' + at(11), '2', '0'); w.marks[at(11)] = 2
        w.gone.add(w.model.pop(at(12))); w.mv(f'{kind}/новый 2.bin', at(12))  # a plain file takes its place
        other = f'Windows/Из Windows {k:03}.bin'
        w.gone.add(w.model.pop(other)); w.mv(at(13), other)  # and it takes the place of a plain one


def on_disk(p):
    """Bytes a file takes on the disk."""
    import ctypes
    high = ctypes.c_ulong()
    return ctypes.windll.kernel32.GetCompressedFileSizeW(p, ctypes.byref(high)) & 0xffff_ffff


def s_photos(w):
    """The disk is nearly full, so the film gets the holes that the deleted photos left."""
    w.put(files('p', [R.randrange(100_000, 500_000) for _ in range(1500)], 'IMG_{:04}.jpg'), 'Фото')
    for i in range(0, 1500, 3): w.rm(f'Фото/IMG_{i:04}.jpg')
    w.put(files('film', [150_000_000], 'фильм.mkv'), 'Кино')


def grow(w, name, times, sizes=range(5000, 9900, 700)):
    """The files of `name` grow in turn, a little at a time, so each lies on the disk in as many pieces."""
    bits = files('bits', sizes, '{}')
    body = {n: bytearray() for n in name}
    data = [open(os.path.join(bits, str(i)), 'rb').read() for i in range(len(sizes))]
    for i in range(times):
        for n in name:
            k = (i + len(n)) % len(sizes); b = os.path.join(bits, str(k))
            w('patch' if body[n] else 'put', *([f'/{n}', str(len(body[n])), b] if body[n] else [b, f'/{n}']))
            body[n] += data[k]
    return body


def change(w, body, name):
    """Every way to change a file that lies in many pieces."""
    bit = os.path.join(files('bit ' + name, [300_000], '{}'), '0'); b, a = open(bit, 'rb').read(), body[name]
    def patch(at):
        w('patch', f'/{name}', str(at), bit)
        a.extend(bytes(max(0, at + len(b) - len(a)))); a[at:at + len(b)] = b
    def cut(size):
        w('cut', f'/{name}', str(size)); a[size:] = bytes(max(0, size - len(a)))
    patch(len(a) * 9 // 10); patch(len(a)); cut(len(a) * 7 // 8); patch(len(a) + 777_777); cut(len(a) + 2_000_000); cut(len(a) * 5 // 6)


def s_pieces(w):
    """Files in thousands of pieces: their lists of pieces do not fit in one file record."""
    body = grow(w, ['раз.bin', 'два.bin', 'три.bin'], 1000)
    change(w, body, 'раз.bin')
    w('rm', '/два.bin'); del body['два.bin']
    w('cut', '/три.bin', '0'); body['три.bin'].clear()
    # Small files made long at once, by size and by a write far away: the gap is zeros.
    bit = os.path.join(files('small', [300], '{}'), '0'); b = open(bit, 'rb').read()
    w('put', bit, '/длинный.bin'); w('cut', '/длинный.bin', '9000000'); body['длинный.bin'] = b + bytes(9_000_000 - 300)
    w('put', bit, '/далеко.bin'); w('patch', '/далеко.bin', '9000000', bit); body['далеко.bin'] = b + bytes(9_000_000 - 300) + b
    w.put(files('film', [30_000_000], 'фильм.mkv'), 'Кино')
    for n, b in body.items(): w.model[n] = hashlib.sha256(b).hexdigest()


def s_manypieces(w):
    """Two files of 30 000 pieces: even the list of their records takes more than one cluster."""
    for n, b in grow(w, ['раз.bin', 'два.bin'], 30_000, [4096]).items(): w.model[n] = hashlib.sha256(b).hexdigest()


def s_large(w):
    """Its place takes more than 64 KB of "in use" bits; other files take it right after."""
    w.put(files('big', [2_600_000_000], 'фильм.mkv'), 'Кино')
    w.rm('Кино/фильм.mkv')
    w.put(files('after', [90_000_000] * 3, 'после {}.bin'), 'После')


def s_damage(w):
    """Calibration: chkdsk must complain about a disk that is broken on purpose."""
    s_tree(w)


def names(off, *records):
    """The link count and the names in file records, as they lie on the disk."""
    with open(IMG, 'rb') as f:
        f.seek(off); b = f.read(512)
        mft = off + struct.unpack('<Q', b[48:56])[0] * struct.unpack('<H', b[11:13])[0] * b[13]
        for n in records:
            f.seek(mft + n * 1024); q = f.read(1024)
            at, out = struct.unpack('<H', q[20:22])[0], []
            while at < 1000 and q[at:at + 4] != b'\xff' * 4:
                kind, size = struct.unpack('<II', q[at:at + 8])
                if kind == 0x30:
                    v = at + struct.unpack('<H', q[at + 20:at + 22])[0]
                    out.append((q[v + 65], q[v + 66:v + 66 + 2 * q[v + 64]].decode('utf-16le', 'replace')))
                at += size
            print(f'  record {n:X}: links {struct.unpack("<H", q[18:20])[0]}, in use {q[22] & 1}, names {out}')


def use_log(off):
    """Fills the log of Windows with other data: all of it but the first 16 KB, as a journal of ours would."""
    with open(IMG, 'r+b') as f:
        f.seek(off); b = f.read(512)
        cluster = struct.unpack('<H', b[11:13])[0] * b[13]
        f.seek(off + struct.unpack('<Q', b[48:56])[0] * cluster + 2 * 1024); q = f.read(1024)
        at = struct.unpack('<H', q[20:22])[0]
        while q[at:at + 4] != b'\x80\0\0\0': at += struct.unpack('<I', q[at + 4:at + 8])[0]
        m = q[at + struct.unpack('<H', q[at + 32:at + 34])[0]:]
        n, k = m[0] & 15, m[0] >> 4
        length, start = int.from_bytes(m[1:1 + n], 'little'), int.from_bytes(m[1 + n:1 + n + k], 'little')
        assert m[1 + n + k] == 0, 'the log is in several pieces'
        f.seek(off + start * cluster); print('the log:', length * cluster, 'bytes, starts with', f.read(4))
        # With these first 16 KB changed Windows does not open the disk (seen 24.12.2026).
        f.seek(off + start * cluster + 16384); f.write(R.randbytes(length * cluster - 16384))


def break_disk(off):
    with open(IMG, 'r+b') as f:
        f.seek(off); b = f.read(512)
        cluster = struct.unpack('<H', b[11:13])[0] * b[13]
        f.seek(off + struct.unpack('<Q', b[48:56])[0] * cluster + 70 * 1024)
        f.write(bytes(4096))


def s_cut(w):
    """Every operation, over a folder with old names large enough for its blocks to split and to join."""
    w.put(files('new', [R.choice([0, 300, 5000, 60_000, 400_000]) for _ in range(40)], 'новый {:03}.bin'), 'Новое')
    w('mkdir', '/Папка')
    names = sorted(k for k in w.model if k.startswith('Windows/'))
    for k in names[:10]: w.mv(k, k[:-4] + ' другое имя.bin')
    for i, k in enumerate(names[10:20]): w.mv(k, f'Папка/{i}.bin')
    for i in range(15): w.rm(f'Новое/новый {i:03}.bin')
    more = files('more', [100] * 120, 'Из Windows {:03} и ещё один.bin')
    for f in sorted(os.listdir(more)): w('put', os.path.join(more, f), '/Windows/' + f)
    w.model |= want(more, 'Windows')
    for k in names[100:200]: w.mv(k, 'Папка/' + k[8:])
    holes(w, 'Windows', 60)
    w('mv', '/Новое', '/Папка/Внутри')
    for k in [k for k in w.model if k.startswith('Новое/')]: w.model['Папка/Внутри/' + k[6:]] = w.model.pop(k)


def before_cutpieces(w):
    """Files in many pieces and with more names than one record holds."""
    w.body = grow(w, ['раз.bin', 'два.bin'], 700)
    w.links = {f'{"имя подлиннее " * 5}{i} {n}': n for n in w.body for i in range(16)}
    for k, n in w.links.items(): w('link', '/' + n, '/' + k)


def s_cutpieces(w):
    """The files that are changed were there before; some of their names go, some change."""
    for n in w.body: change(w, w.body, n)
    names = list(w.links)
    for k in names[::5]: w('rm', '/' + k); del w.links[k]
    for k in names[1::5]: w('mv', '/' + k, '/новое ' + k); w.links['новое ' + k] = w.links.pop(k)
    for k, n in [*w.links.items(), *((n, n) for n in w.body)]: w.model[k] = hashlib.sha256(w.body[n]).hexdigest()


def healed(stand, state, off, old, kept):
    """The disk comes back to a Mac first: our journal finishes the work, and chkdsk has nothing to repair."""
    shutil.copy(state, IMG)
    was = own(off) if LOCK else None
    r = run(stand, 'open', IMG, str(off))
    if LOCK and own(off) != was: print(os.path.basename(state), 'what BitLocker keeps for itself was written'); return False
    v = attach('ReadOnly')
    c, now = run('chkdsk', v), tree(v + '\\')
    whole = all(open(os.path.join(v + '\\', k), 'rb').read(len(b)) == b for k, b in kept.items() if k in now) and set(kept) <= set(now)
    detach()
    gone = [k for k, h in old.items() if h not in now.values()]
    good = not r.returncode and not c.returncode and not gone and whole
    if not good: print(os.path.basename(state), 'after our journal:', r.returncode, r.stderr.strip()[:300], 'chkdsk', c.returncode, 'gone', gone[:3], '\n    ' + problems(c)[:600])
    return good


def left_alone(stand, state, off):
    """Windows works with the disk before us, and does not check it: what it wrote stays."""
    shutil.copy(state, IMG)
    v = attach('ReadWrite')
    try:
        for i in range(30): open(f'{v}\\from Windows {i}.txt', 'w').write('x' * 3000)
    except OSError as x:
        print(os.path.basename(state), 'Windows cannot write:', x); detach(); return True
    detach()
    r = run(stand, 'open', IMG, str(off))
    v = attach('ReadWrite'); run('chkdsk', v, '/f', '/x')
    there = sum(os.path.exists(f'{v}\\from Windows {i}.txt') and open(f'{v}\\from Windows {i}.txt').read() == 'x' * 3000 for i in range(30))
    detach()
    print(os.path.basename(state), 'Windows first, then we:', 'opened' if not r.returncode else 'refused', f'- files of Windows {there} of 30')
    return there == 30


def cut(stand, name, every):
    """The power goes off in the middle of the work and the disk goes straight to Windows:
    chkdsk must repair it, and every file that was there before must still be somewhere on it.
    'cut' tears writes by 4096 bytes, as disks do; 'cut512' by single sectors, the worst case."""
    off = new_disk('4096', 96, 400, 20_000)
    w = Work(off)
    if name == 'cutpieces':  # the files in pieces are on the disk before the work starts
        before_cutpieces(w)
        assert not w.run(stand), 'files in pieces were refused'
        w.lines = []
        whole = {n: bytes(b) for n, b in w.body.items()}
    old = tree(os.path.join(SRC, 'win'))
    globals()['s_cutpieces' if name == 'cutpieces' else 's_cut'](w)
    # Of a file changed in place, the part before the first change must survive.
    kept = {}
    for n in w.body if name == 'cutpieces' else ():
        at = min(int(l.split('\t')[2]) for l in w.lines if l.split('\t')[1] == '/' + n)
        kept[n] = whole[n][:at]
    log, saved, start = os.path.join(W, 'log'), os.path.join(W, 'states'), os.path.join(W, 'start.vhd')
    os.makedirs(saved)
    shutil.copy(IMG, start)
    assert not w.run(stand, '--log', log, '--every', every), 'the run itself was refused'
    r = run(stand, 'states', start, str(off), log, os.path.join(W, 'script.txt'), '--tear', '512' if name == 'cut512' else '4096', '--save', saved, '40')
    print(r.stdout[:3000], r.stderr)
    assert r.returncode in (0, 1) and os.listdir(saved), 'no states to judge'
    # The stand looks at every state, Windows at forty of them.
    signs = 'two owners', 'run list', 'attribute list', 'cannot be checked', 'marked free'
    bad = [x for x in r.stdout.splitlines() if x.strip()[:1].isdigit() and 'BROKEN' in x and any(s in x for s in signs)]
    zero = ['broken and not marked 0'] + (['old files damaged in 0'] if name != 'cut512' else [])
    bad += [x for x in r.stdout.splitlines() if x.startswith('states') and not all(z in x for z in zero)]
    bad += [x for x in r.stdout.splitlines() if x.startswith('after our journal') and 'not writable 0 of' not in x]
    known = set(w.model.values()) | w.old | w.gone | {hashlib.sha256(b'').hexdigest()}
    lost = unrepaired = unmarked = garbage = helpless = trampled = 0
    for i, s in enumerate(sorted(os.listdir(saved))):
        if i % 2 == 0: helpless += not healed(stand, os.path.join(saved, s), off, old, kept)
        if i % 4 == 1: trampled += not left_alone(stand, os.path.join(saved, s), off)
        shutil.move(os.path.join(saved, s), IMG)
        v = attach('ReadWrite')
        said = run('fsutil', 'dirty', 'query', v)
        marked = said.stdout.strip().endswith('is Dirty')
        c = run('chkdsk', v, '/f', '/x')
        again = run('chkdsk', v, '/f', '/x')
        now = tree(v + '\\')
        got = set(now.values())
        strange = [k for k, h in now.items() if h not in known and k not in kept and not k.endswith(tuple(kept) or '/')]
        garbage += bool(strange)
        gone = [k for k, h in old.items() if h not in got]
        for k, b in kept.items():
            with open(os.path.join(v + '\\', k), 'rb') as f: gone += [k] * (f.read(len(b)) != b)
        detach()
        # Taking the mark off is two writes; between them only the copy of the mark differs.
        text = problems(c)
        repaired = [x for x in text.splitlines() if re.match('Correcting|Deleting|Recovering|Fixing|Sorting', x) and 'MFT) mirror' not in x]
        # A torn root folder cannot be opened, and then there is no answer about the mark.
        bare = said.stdout.strip().endswith('is NOT Dirty') and bool(repaired)
        lost, unrepaired, unmarked = lost + bool(gone), unrepaired + bool(again.returncode), unmarked + bare
        print(f'{s}: {'marked' if marked else 'NOT marked'}, chkdsk {c.returncode} then {again.returncode}, old files gone {len(gone)} {gone[:2]}, not what was written {len(strange)} {strange[:2]}')
        if gone or strange or bare: print('   ', (said.stdout + said.stderr).strip(), '\n    ' + '\n    '.join(text.splitlines()[:8]))
    print(f'VERDICT: old files gone in {lost} states, files with garbage in {garbage}, not repaired {unrepaired}, damaged and not marked {unmarked}')
    print(f'after our journal: not whole for Windows {helpless}, changes of Windows lost {trampled}')
    if helpless or trampled: print('VERDICT: DAMAGE by our journal')
    if bad: print('VERDICT: DAMAGE seen by the stand', bad)
    return 2 if bad or lost or garbage or unrepaired or unmarked or helpless or trampled else 0


MB = {'photos': 520, 'pieces': 100, 'large': 3000, 'many': 300, 'folder': 200}


def main(stand, name, cluster='4096', sector='512', lock=''):
    global IMG, SECTOR, LOCK
    stand, SECTOR, LOCK = os.path.abspath(stand), int(sector), lock
    if SECTOR != 512: IMG += 'x'
    if name.startswith('cut'):
        return cut(stand, name, cluster)
    off = new_disk(cluster, MB.get(name, 400) + (700 if name == 'folder' and cluster != '4096' else 0), short=name == 'short', stand=stand if name == 'format' else None)
    w = Work(off)
    globals()['s_' + name](w)
    if name == 'short': names(off, 0x27, 0x3B, 0x50)
    refused, m = w.run(stand), w.model
    if name == 'short': names(off, 0x27, 0x3B, 0x50)
    if name == 'damage': break_disk(off)
    if name == 'logbody': use_log(off)

    v = attach('ReadOnly')
    c1 = run('chkdsk', v)
    got = tree(v + '\\')
    for e in getattr(w, 'empty', []): assert os.listdir(f'{v}\\{e}') == [], f'{e} is not an empty folder'
    extras = extras_in_windows(w, v) if name in ('extras', 'packed') else []
    detach()
    v = attach('ReadWrite')
    try:
        open(v + '\\written by Windows.txt', 'w').write('ok')
    except OSError as x:
        print('Windows cannot write:', x); got['Windows cannot write'] = '-'
    c2 = run('chkdsk', v, '/f', '/x')
    detach()
    missing = [k for k in m if k not in got]
    # A refused rename or removal leaves the old name: its content is still a content we know.
    known = set(m.values()) | w.old | w.gone if refused else set()
    strange = [k for k in got if k not in m and got[k] not in known]
    # What a refused operation should have replaced may still be there, and nothing else.
    wrong = [k for k in m if k in got and got[k] != m[k] and m[k] and not (refused and got[k] in w.gone)]
    print(f'files: expected {len(m)}, same {len(m) - len(wrong) - len(missing)}, missing {len(missing)}, different {len(wrong)}, strange {len(strange)}')
    print(' ', missing[:3], wrong[:3], strange[:3])
    print(f'chkdsk: read-only {c1.returncode}, /f {c2.returncode}')
    if c1.returncode or c2.returncode: print(problems(c1), '\n--- /f\n' + problems(c2))
    if name == 'damage':
        sees = c1.returncode and c2.returncode
        print('VERDICT:', 'the judge sees damage' if sees else 'THE JUDGE IS BLIND')
        return 0 if sees else 2
    # A file that was not refused itself has to be somewhere, whatever else was refused.
    lost = len((w.old - w.gone | {h for h in m.values() if h}) - set(got.values()))
    if lost: print(f'  {lost} files are gone')
    if extras: print('extras are not as they were made:', extras[:9])
    damaged = extras or c1.returncode or c2.returncode or wrong or strange or lost or (missing and not refused)
    print('VERDICT:', 'DAMAGE' if damaged else f'{refused} refused, nothing damaged' if refused else 'clean')
    return 2 if damaged else 1 if refused else 0


if __name__ == '__main__':
    try:
        sys.exit(main(*sys.argv[1:]))
    except AssertionError as x:
        print('VERDICT: the judge itself failed:', x)
        sys.exit(3)

"""Windows judges what this branch writes to a disk that Windows itself formatted.

Windows makes the disk and puts files on it, the engine changes it, then two judges that
are not us look at the result: chkdsk, and every file's SHA-256 read by Windows' own driver.

Elevated Windows only:  python judge.py <stand.exe> <scenario> [cluster size; for cut: operations in one go]
Exit 0: everything was written and nothing is damaged. 1: the engine refused to write
something. 2: damage. 3: the judge itself failed. The last line says which.
"""
import hashlib, os, random, re, shutil, struct, subprocess as sp, sys

W = os.path.join(os.environ.get('RUNNER_TEMP', 'C:\\'), 'judge')
IMG, SRC = os.path.join(W, 'disk.vhd'), os.path.join(W, 'src')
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
    return r.stdout.strip()[0] + ':'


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
    for d, ds, fs in os.walk(root):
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


def new_disk(cluster, mb, count=60, largest=200_000, short=False):
    """Windows formats the disk and writes the first files."""
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(SRC)
    diskpart(f'create vdisk file="{IMG}" maximum={mb} type=fixed', f'select vdisk file="{IMG}"', 'attach vdisk',
             'convert mbr', 'create partition primary', f'format fs=ntfs unit={cluster} label=JUDGE quick', 'assign')
    detach()
    v = attach('ReadWrite')
    if short: assert run('fsutil', '8dot3name', 'set', v, '0').returncode == 0, 'short names'
    shutil.copytree(files('win', [R.randrange(largest) for _ in range(count)], 'Из Windows {:03}.bin'), v + '\\Windows')
    detach()
    with open(IMG, 'rb') as f:
        mbr = f.read(512)
    return struct.unpack('<I', mbr[454:458])[0] * 512


class Work:
    """What to do with the disk, done in one go through the layer, as Finder will."""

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
        r = run(stand, 'run', IMG, str(self.off), p, '--sync', 'none', *more)
        assert r.returncode in (0, 1), r.stderr
        refused = r.stderr.splitlines()
        # A copy that was refused in the middle leaves a part of the file; Finder removes it.
        # A folder that was refused takes everything in it along.
        no = [x[len('refused: /'):].split(': ')[0] for x in refused if x.startswith('refused: /')]
        for k in [k for k in self.model if any(k == n or k.startswith(n + '/') for n in no)]: self.model[k] = None
        print('the engine:', r.stdout.strip())
        for x in refused[:4]: print('  ' + x[:300])
        return len(refused)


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


def s_short(w):
    """Windows gave every file a second, short name (8.3), as it does on many disks."""
    s_ops(w)


def s_folder(w):
    w.put(files('f', [i % 300 * 11 for i in range(10_000)], 'Документ {:05}.txt'), 'Много')


def s_many(w):
    for q in range(160): d = files(f'm/п{q:03}', [40] * 250, 'ф{:04}.txt')
    w.put(os.path.dirname(d), 'Тысячи')


def s_photos(w):
    """The disk is nearly full, so the film gets the holes that the deleted photos left."""
    w.put(files('p', [R.randrange(100_000, 500_000) for _ in range(1500)], 'IMG_{:04}.jpg'), 'Фото')
    for i in range(0, 1500, 3): w.rm(f'Фото/IMG_{i:04}.jpg')
    w.put(files('film', [150_000_000], 'фильм.mkv'), 'Кино')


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


def break_disk(off):
    with open(IMG, 'r+b') as f:
        f.seek(off); b = f.read(512)
        cluster = struct.unpack('<H', b[11:13])[0] * b[13]
        f.seek(off + struct.unpack('<Q', b[48:56])[0] * cluster + 70 * 1024)
        f.write(bytes(4096))


def cut(stand, name, every):
    """The power goes off in the middle of the work and the disk goes straight to Windows:
    chkdsk must repair it, and every file that was there before must still be somewhere on it.
    'cut' tears writes by 4096 bytes, as disks do; 'cut512' by single sectors, the worst case."""
    off = new_disk('4096', 96, 400, 20_000)
    w, old = Work(off), tree(os.path.join(SRC, 'win'))
    w.put(files('new', [R.choice([0, 300, 5000, 60_000, 400_000]) for _ in range(40)], 'новый {:03}.bin'), 'Новое')
    w('mkdir', '/Папка')
    names = sorted(k for k in w.model if k.startswith('Windows/'))
    for k in names[:10]: w.mv(k, k[:-4] + ' другое имя.bin')
    for i, k in enumerate(names[10:20]): w.mv(k, f'Папка/{i}.bin')
    for i in range(15): w.rm(f'Новое/новый {i:03}.bin')
    # The folder with old names is large enough for its blocks to split and to join.
    more = files('more', [100] * 120, 'Из Windows {:03} и ещё один.bin')
    for f in sorted(os.listdir(more)): w('put', os.path.join(more, f), '/Windows/' + f)
    for k in names[100:200]: w.mv(k, 'Папка/' + k[8:])
    w('mv', '/Новое', '/Папка/Внутри')
    log, saved, start = os.path.join(W, 'log'), os.path.join(W, 'states'), os.path.join(W, 'start.vhd')
    os.makedirs(saved)
    shutil.copy(IMG, start)
    assert not w.run(stand, '--log', log, '--every', every), 'the run itself was refused'
    r = run(stand, 'states', start, str(off), log, os.path.join(W, 'script.txt'), '--tear', '4096' if name == 'cut' else '512', '--save', saved, '40')
    print(r.stdout[:3000], r.stderr)
    assert r.returncode in (0, 1) and os.listdir(saved), 'no states to judge'
    # The stand looks at every state, Windows at forty of them.
    signs = 'two owners', 'run list', 'attribute list', 'cannot be checked'
    bad = [x for x in r.stdout.splitlines() if x.strip()[:1].isdigit() and 'BROKEN' in x and any(s in x for s in signs)]
    zero = ['broken and not marked 0'] + (['old files damaged in 0'] if name == 'cut' else [])
    bad += [x for x in r.stdout.splitlines() if x.startswith('states') and not all(z in x for z in zero)]
    known = set(w.model.values()) | set(tree(more).values()) | w.old | w.gone | {hashlib.sha256(b'').hexdigest()}
    lost = unrepaired = unmarked = garbage = 0
    for s in sorted(os.listdir(saved)):
        shutil.move(os.path.join(saved, s), IMG)
        v = attach('ReadWrite')
        said = run('fsutil', 'dirty', 'query', v)
        marked = said.stdout.strip().endswith('is Dirty')
        c = run('chkdsk', v, '/f', '/x')
        again = run('chkdsk', v, '/f', '/x')
        now = tree(v + '\\')
        got = set(now.values())
        strange = [k for k, h in now.items() if h not in known]
        garbage += bool(strange)
        detach()
        gone = [k for k, h in old.items() if h not in got]
        # Taking the mark off is two writes; between them only the copy of the mark differs.
        text = problems(c)
        repaired = [x for x in text.splitlines() if re.match('Correcting|Deleting|Recovering|Fixing|Sorting', x) and 'MFT) mirror' not in x]
        # A torn root folder cannot be opened, and then there is no answer about the mark.
        bare = said.stdout.strip().endswith('is NOT Dirty') and bool(repaired)
        lost, unrepaired, unmarked = lost + bool(gone), unrepaired + bool(again.returncode), unmarked + bare
        print(f'{s}: {'marked' if marked else 'NOT marked'}, chkdsk {c.returncode} then {again.returncode}, old files gone {len(gone)} {gone[:2]}, not what was written {len(strange)} {strange[:2]}')
        if gone or strange or bare: print('   ', (said.stdout + said.stderr).strip(), '\n    ' + '\n    '.join(text.splitlines()[:8]))
    print(f'VERDICT: old files gone in {lost} states, files with garbage in {garbage}, not repaired {unrepaired}, damaged and not marked {unmarked}')
    if bad: print('VERDICT: DAMAGE seen by the stand', bad)
    return 2 if bad or lost or garbage or unrepaired or unmarked else 0


MB = {'photos': 520, 'large': 3000, 'many': 300, 'folder': 200}


def main(stand, name, cluster='4096'):
    stand = os.path.abspath(stand)
    if name.startswith('cut'):
        return cut(stand, name, cluster)
    off = new_disk(cluster, MB.get(name, 400) + (700 if name == 'folder' and cluster != '4096' else 0), short=name == 'short')
    w = Work(off)
    globals()['s_' + name](w)
    if name == 'short': names(off, 0x27, 0x3B, 0x50)
    refused, m = w.run(stand), w.model
    if name == 'short': names(off, 0x27, 0x3B, 0x50)
    if name == 'damage': break_disk(off)

    v = attach('ReadOnly')
    c1 = run('chkdsk', v)
    got = tree(v + '\\')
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
    wrong = [k for k in m if k in got and got[k] != m[k] and m[k] and got[k] not in known]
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
    damaged = c1.returncode or c2.returncode or wrong or strange or lost or (missing and not refused)
    print('VERDICT:', 'DAMAGE' if damaged else f'{refused} refused, nothing damaged' if refused else 'clean')
    return 2 if damaged else 1 if refused else 0


if __name__ == '__main__':
    try:
        sys.exit(main(*sys.argv[1:]))
    except AssertionError as x:
        print('VERDICT: the judge itself failed:', x)
        sys.exit(3)

"""Windows judges what this branch writes to a disk that Windows itself formatted.

Windows makes the disk and puts files on it, the engine changes it, then two judges that
are not us look at the result: chkdsk, and every file's SHA-256 read by Windows' own driver.

Elevated Windows only:  python judge.py <rust-fs-ntfs.exe> <scenario> [cluster size]
Exit 0: everything was written and nothing is damaged. 1: the engine refused to write
something. 2: damage. The last line says which.
"""
import hashlib, os, random, shutil, struct, subprocess as sp, sys, time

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


def digest(p):
    with open(p, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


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
            f.write(R.randbytes(n))
    return d


def new_disk(cluster, mb):
    """Windows formats the disk and writes the first files."""
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(SRC)
    diskpart(f'create vdisk file="{IMG}" maximum={mb} type=fixed', f'select vdisk file="{IMG}"', 'attach vdisk',
             'convert mbr', 'create partition primary', f'format fs=ntfs unit={cluster} label=JUDGE quick', 'assign')
    detach()
    v = attach('ReadWrite')
    shutil.copytree(files('win', [R.randrange(200_000) for _ in range(60)], 'Из Windows {:03}.bin'), v + '\\Windows')
    detach()
    with open(IMG, 'rb') as f:
        mbr = f.read(512)
    return struct.unpack('<I', mbr[454:458])[0] * 512


class Engine:
    def __init__(self, exe, offset):
        self.exe, self.off, self.refused, self.time = exe, str(offset), [], 0.0

    def __call__(self, cmd, *a, data=None):
        t = time.time()
        r = sp.run([self.exe, 'fs', '--offset', self.off, IMG, cmd, *a], input=data, capture_output=True)
        self.time += time.time() - t
        if r.returncode:
            self.refused.append(f"{cmd} {a[-1]}: {r.stderr.decode('utf-8', 'replace').strip()[-300:]}")
        return r.returncode == 0

    def put(self, src, dst):
        """Copy a folder; what the engine did not take is a refusal, not damage."""
        self('import', '--recursive', src, dst)


# Every scenario changes the disk and returns the files that must be on it.
def want(d, dst):
    return {f'{dst}/{k}': v for k, v in tree(d).items()}


def s_tree(e, m):
    d = files('t', [R.choice([0, 1, 700, 4096, 70_000, 900_000]) for _ in range(150)], 'Файл Ёж № {:03}.dat')
    files('t/глубже/ещё глубже', [R.randrange(3_000_000) for _ in range(40)], '日本 ' + 'д' * 150 + ' {:03}')
    e.put(d, '/Дерево')
    m |= want(d, 'Дерево')


def s_ops(e, m):
    s_tree(e, m)
    names = sorted(k for k in m if k.startswith('Windows/'))
    for k in names[:20]:
        n = k.replace('Из Windows', 'Новое имя')
        if e('mv', '/' + k, '/' + n): m[n] = m.pop(k)
    for k in names[20:40]:
        if e('rm', '/' + k): m.pop(k)
    e('mkdir', '-p', '/Новая/внутри')
    if e('mv', '/' + names[40], '/Новая/внутри/перенесён.bin'): m['Новая/внутри/перенесён.bin'] = m.pop(names[40])
    if e('mv', '/Новая/внутри', '/Папка'): m['Папка/перенесён.bin'] = m.pop('Новая/внутри/перенесён.bin')
    big, bit = bytearray(R.randbytes(5_000_000)), R.randbytes(12_345)
    e('write', '/правка.bin', data=bytes(big))
    e('write', '--at', '1234567', '/правка.bin', data=bit); big[1234567:1234567 + len(bit)] = bit
    e('write', '--at', '6000000', '/правка.bin', data=bit); big += bytes(1_000_000) + bit
    e('truncate', '/правка.bin', '3000001')
    m['правка.bin'] = hashlib.sha256(big[:3_000_001]).hexdigest()


def s_folder(e, m):
    d = files('f', [i % 300 * 11 for i in range(10_000)], 'Документ {:05}.txt')
    e.put(d, '/Много')
    m |= want(d, 'Много')


def s_many(e, m):
    for q in range(80): d = files(f'm/п{q:02}', [40] * 250, 'ф{:04}.txt')
    d = os.path.dirname(d)
    e.put(d, '/Тысячи')
    m |= want(d, 'Тысячи')


def s_photos(e, m):
    d = files('p', [R.randrange(100_000, 500_000) for _ in range(1500)], 'IMG_{:04}.jpg')
    e.put(d, '/Фото')
    m |= want(d, 'Фото')
    for i in range(0, 1500, 3):
        if e('rm', f'/Фото/IMG_{i:04}.jpg'): m.pop(f'Фото/IMG_{i:04}.jpg')
    f = files('film', [163_000_000], 'фильм.mkv')
    e('import', os.path.join(f, 'фильм.mkv'), '/фильм.mkv')
    m['фильм.mkv'] = digest(os.path.join(f, 'фильм.mkv'))


def s_damage(e, m):
    """Calibration: chkdsk must complain about a disk that is broken on purpose."""
    s_tree(e, m)
    with open(IMG, 'r+b') as f:
        f.seek(int(e.off)); b = f.read(512)
        cluster = struct.unpack('<H', b[11:13])[0] * b[13]
        f.seek(int(e.off) + struct.unpack('<Q', b[48:56])[0] * cluster + 70 * 1024)
        f.write(bytes(4096))


MB = {'photos': 700}


def main(exe, name, cluster='4096'):
    m = {}
    e = Engine(os.path.abspath(exe), new_disk(cluster, MB.get(name, 1024)))
    m |= want(os.path.join(SRC, 'win'), 'Windows')
    globals()['s_' + name](e, m)
    print(f'{name}, cluster {cluster}: the engine worked {e.time:.0f} s, refusals {len(e.refused)}')
    for x in e.refused[:5]: print('  refused', x)

    v = attach('ReadOnly')
    c1 = run('chkdsk', v)
    got = tree(v + '\\')
    detach()
    v = attach('ReadWrite')
    open(v + '\\written by Windows.txt', 'w').write('ok')
    c2 = run('chkdsk', v, '/f', '/x')
    detach()
    wrong = [k for k in m if k in got and got[k] != m[k]]
    extra = [k for k in got if k not in m]
    missing = [k for k in m if k not in got]
    print(f'files: expected {len(m)}, same {len(m) - len(wrong) - len(missing)}, missing {len(missing)}, different {len(wrong)}, extra {len(extra)}')
    print(' ', missing[:3], wrong[:3], extra[:3])
    print(f'chkdsk: read-only {c1.returncode}, /f {c2.returncode}')
    if c1.returncode or c2.returncode: print(c1.stdout[-1500:], c2.stdout[-1500:])

    damaged = c1.returncode or c2.returncode or wrong or extra or (missing and not e.refused)
    if name == 'damage':
        print('VERDICT:', 'the judge sees damage' if c1.returncode and c2.returncode else 'THE JUDGE IS BLIND')
        return 0 if c1.returncode and c2.returncode else 2
    print('VERDICT:', 'DAMAGE' if damaged else 'refused, nothing damaged' if e.refused else 'clean')
    return 2 if damaged else 1 if e.refused else 0


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))

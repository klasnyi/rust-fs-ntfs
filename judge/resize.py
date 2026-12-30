"""Windows makes a disk and fills it, the layer gives its volume another size, Windows judges: every file by its content, chkdsk, the size.
python resize.py <stand> sizes|full|cuts|moving|snapshots [unit=4096] [gpt] [ours] [from=N] [at=MB] [touch] [windows] [quiet] [tear=4096]
`ours`: the volume is formatted by the layer; `cuts`: the power goes at each of the last writes, `moving`: at some while files move."""
import hashlib, os, re, shutil, struct, subprocess as sp, sys, time, zlib

STAND, WHAT, MORE = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3:]
UNIT = next((m[5:] for m in MORE if m.startswith('unit=')), '4096')
AT = next((int(m[3:]) for m in MORE if m.startswith('at=')), 0)
TEAR = next((m[5:] for m in MORE if m.startswith('tear=')), '4096')
FROM = next((int(m[5:]) for m in MORE if m.startswith('from=')), 1)
GPT, OURS = 'gpt' in MORE, 'ours' in MORE
IMAGE, MB = os.path.abspath('resize.vhd'), 1 << 20
U = struct.unpack_from
bad = 0


def run(*a): return sp.run(a, capture_output=True, text=True, errors='replace')


def part(*lines):
    with open('d.txt', 'w') as f: f.write('\n'.join((f'select vdisk file="{IMAGE}"',) + lines))
    return run('diskpart', '/s', 'd.txt')


def place():
    """Where the NTFS partition starts and how long it is, in bytes."""
    with open(IMAGE, 'rb') as f:
        m = f.read(512)
        if m[450] != 0xEE:
            i = next(i for i in range(4) if m[446 + 16 * i + 4] == 7)
            return tuple(512 * x for x in U('<II', m, 446 + 16 * i + 8))
        f.seek(512); at, n, one = U('<QII', f.read(512), 72); f.seek(at * 512); e = f.read(n * one)
        for i in range(n):
            a, b = U('<QQ', e, i * one + 32); f.seek(a * 512)
            if any(e[i * one:i * one + 16]) and f.read(8)[3:7] == b'NTFS': return a * 512, (b - a + 1) * 512


def table(size):
    """The partition gets the size in the table, as the app will do it."""
    start, old = place()
    with open(IMAGE, 'r+b') as f:
        m = f.read(512)
        if m[450] != 0xEE:
            i = next(i for i in range(4) if U('<I', m, 446 + 16 * i + 8)[0] * 512 == start)
            f.seek(446 + 16 * i + 12); return f.write(struct.pack('<I', size // 512))
        f.seek(512); h = f.read(512); back = U('<Q', h, 32)[0]; at, n, one = U('<QII', h, 72)
        f.seek(at * 512); e = bytearray(f.read(n * one)); f.seek(back * 512); b = f.read(512); far = U('<Q', b, 72)[0]
        i = next(i for i in range(n) if U('<Q', e, i * one + 32)[0] * 512 == start)
        struct.pack_into('<Q', e, i * one + 40, (start + size) // 512 - 1)
        def head(old, list_at):
            x = bytearray(old); struct.pack_into('<Q', x, 72, list_at); struct.pack_into('<I', x, 88, zlib.crc32(e))
            struct.pack_into('<I', x, 16, 0); struct.pack_into('<I', x, 16, zlib.crc32(x[:92])); return x
        for what, where in ((e, far), (head(b, far), back), (head(h, far), 1), (e, at), (head(h, at), 1)): f.seek(where * 512); f.write(what)


def attach():
    part('attach vdisk')
    for _ in range(16):
        if os.path.exists('T:\\'): return True
        time.sleep(.5)
    part(f'select partition {2 if GPT else 1}', 'assign letter=T'); time.sleep(2)
    return os.path.exists('T:\\')


def detach(): part('detach vdisk'); time.sleep(1)


def sums():
    out = {}
    for r, ds, ns in os.walk('T:\\'):
        if 'System Volume' in r: continue
        for n in ns:
            p = os.path.join(r, n)
            for s in ('', ':s') if n.startswith('two') else ('',):
                with open(p + s, 'rb') as f: out[p + s] = hashlib.sha256(f.read()).hexdigest()
    return out


def judge(what, was, clean=True):
    """`clean`: chkdsk has to find nothing. Otherwise it mends the disk, and the files have to be there after that too."""
    global bad
    there = attach()
    try: now = sums() if there else None
    except OSError as x: now = str(x)
    a = run('chkdsk', 'T:'); b = run('chkdsk', 'T:', '/scan') if clean else None
    size = run('powershell', '-c', '(Get-Volume T).Size').stdout.strip()
    # Code 11: Windows has found no room for its own copy of a full disk.
    ok = now == was and (not clean or a.returncode == 0 and b.returncode in (0, 11)); after = ''
    if not clean and a.returncode:
        f = run('chkdsk', 'T:', '/f', '/x'); time.sleep(1); then = sums() if os.path.exists('T:\\') or attach() else None
        ok &= then == was; after = f' | after /f ({f.returncode}): files the same {then == was}, chkdsk {run("chkdsk", "T:").returncode}'
    bad += not ok
    print('OK ' if ok else 'BAD', what, '| opens', there, '| files', len(was), 'the same', now == was, '| chkdsk', a.returncode, b and b.returncode, '| size', size, after, flush=True)
    if not ok: print('   ', ' '.join(a.stdout.split())[-600:])
    detach()


def stand(*a, code=0):
    start, size = place()
    r = run(STAND, a[0], IMAGE, str(start), str(max(size, a[1] * MB if len(a) > 1 else 0)), *([str(a[1] * MB)] if len(a) > 1 else []), *a[2:])
    print('   ', *a, '→', r.returncode, (r.stdout + r.stderr).strip()[-200:], flush=True)
    assert r.returncode in (0, code), r.stderr
    return r


def resize(mb, was, judged=True):
    if mb * MB > place()[1]: table(mb * MB)
    stand('resize', mb)
    if judged: judge(f'{mb} MB, the table not yet', was)
    if mb * MB < place()[1]: table(mb * MB); judge(f'{mb} MB', was)


def make(whole, first):
    with open('d.txt', 'w') as f: f.write(f'create vdisk file="{IMAGE}" maximum={whole} type=fixed')
    run('diskpart', '/s', 'd.txt')
    kind = 'fs=exfat label=SIZE quick' if OURS else f'fs=ntfs label=SIZE quick unit={UNIT}'
    part('attach vdisk', *['convert gpt'] * GPT, f'create partition primary size={first}', f'format {kind}', 'assign letter=T')
    if OURS:
        detach()
        with open(IMAGE, 'rb') as f: start, count = U('<II', f.read(512), 454)
        r = run(STAND, 'format', IMAGE, str(start * 512), str(count * 512), 'SIZE'); assert r.returncode == 0, r.stderr
        attach()
    os.makedirs('T:\\a\\b')
    def save(p, data):
        with open('T:\\' + p, 'wb') as f: f.write(data)
    for i in range(1000): save(f'a\\{i}.bin', os.urandom(480_000 if i % 2 else 40_000))
    for i in range(1000):  # small holes everywhere, and most of the files near the beginning go away
        if i % 2 == 0 or i < 600: os.remove(f'T:\\a\\{i}.bin')
    save('pieces.bin', os.urandom(30_000_000))
    for i in range(3000): save(f'a\\b\\a file with a long name so that the folder takes some place {i}.txt', b'%d' % i * 300)
    save('packed.txt', b'A line that is easy to compress. ' * 90000); run('compact', '/c', 'T:\\packed.txt')
    save('two.txt', b'main'); save('two.txt:s', os.urandom(700_000)); os.link('T:\\two.txt', 'T:\\two-link.txt')
    run('fsutil', 'file', 'createnew', 'T:\\holes.bin', '0'); run('fsutil', 'sparse', 'setflag', 'T:\\holes.bin')
    with open('T:\\holes.bin', 'r+b') as f: f.seek(20_000_000); f.write(b'end' * 9000)
    was = sums(); print('files', len(was), '| Windows itself could take away:', ' '.join(part(f'select partition {2 if GPT else 1}', 'shrink querymax').stdout.split())[-30:])
    detach(); return was


def least(): return -(-int(re.search(r'least (\d+)', stand('room').stdout)[1]) // MB)


def sizes():
    was = make(1000, 600); judge('as Windows made it', was)
    n = least(); assert n < 560, n
    for mb in ((n + 600) // 2, n, 900, n + 40, 960): resize(mb, was)
    attach()
    with open('T:\\new.bin', 'wb') as f: f.write(os.urandom(200_000_000))
    was = sums(); detach(); judge('Windows has worked with it', was)
    r = run(STAND, 'resize', IMAGE, *map(str, place()), str(8 * MB)); print('    8 MB →', r.returncode, r.stderr.strip()); assert r.returncode == 2
    judge('refused, nothing has changed', was)
    # Is the judge blind? A byte of the map of used places is another one.
    start = place()[0]
    with open(IMAGE, 'r+b') as f:
        f.seek(start); b = f.read(512); at = start + U('<Q', b, 48)[0] * b[13] * 512 + 6 * 1024; f.seek(at); r = f.read(1024)
        o = U('<H', r, 20)[0]
        while U('<I', r, o)[0] != 0x80: o += U('<I', r, o + 4)[0]
        runs = r[o + U('<H', r, o + 32)[0]:]; n, m = runs[0] & 15, runs[0] >> 4
        at = start + int.from_bytes(runs[1 + n:1 + n + m], 'little', signed=True) * b[13] * 512 + 500; f.seek(at); x = f.read(1)[0]; f.seek(at); f.write(bytes([x ^ 0xFF]))
    before = bad; judge('CONTROL, has to be BAD', was); assert bad == before + 1, 'THE JUDGE IS BLIND'
    return before


def full():
    """Not a free place on the volume, and it grows."""
    was = make(1000, 600); attach()
    with open('T:\\full.bin', 'wb', buffering=0) as f:
        size = MB
        while size >= 512:
            try: f.write(os.urandom(size))
            except OSError: size //= 2
    was = sums(); print('    free:', shutil.disk_usage('T:\\').free); detach(); resize(960, was); return bad


def cuts(moving):
    was = make(1000, 600); base = IMAGE + '.base'; os.replace(IMAGE, base)
    for mb in (330,) if moving else (330, 900):
        shutil.copyfile(base, IMAGE)
        if mb > 600: table(mb * MB)
        writes = int(re.search(r'(\d+) writes', stand('resize', mb).stdout)[1])
        some = range(FROM, writes, max(1, writes // 9)) if moving else range(max(1, writes - 16), writes)
        for n in some:
            shutil.copyfile(base, IMAGE)
            if mb > 600: table(mb * MB)
            stand('resize', mb, '--power', str(n), '--tear', TEAR, code=9); keep = IMAGE + '.cut'; shutil.copyfile(IMAGE, keep)
            judge(f'{mb} MB, the power went after {n} of {writes}', was, clean=False)
            # And if it comes back to the app instead: it goes on.
            os.replace(keep, IMAGE); stand('resize', mb); judge(f'{mb} MB, done again', was)
    return bad


def snapshots():
    was = make(2600, 2000); attach(); print('   ', ' '.join(run('vssadmin', 'create', 'shadow', '/for=T:').stdout.split())[-120:])
    def old():
        m = re.findall(r'(\\\\\?\\GLOBALROOT\S+)', run('vssadmin', 'list', 'shadows', '/for=T:').stdout)
        if not m: return 'no snapshots'
        out = {}
        for n in sorted(os.listdir(m[-1] + '\\a')):
            if n.endswith('.bin'):
                with open(rf'{m[-1]}\a\{n}', 'rb') as f: out[n] = hashlib.sha256(f.read()).hexdigest()
        return out
    kept = old(); assert len(kept) == 200, kept
    for i in range(601, 1000, 2):
        with open(f'T:\\a\\{i}.bin', 'r+b') as f: f.write(os.urandom(480_000))
    assert old() == kept; was = sums(); detach()
    if 'touch' in MORE:  # nothing but a small file written by the layer
        with open('a.txt', 'w') as f: f.write('a')
        with open('s.txt', 'w') as f: f.write('put\ta.txt\t/new.txt')
        r = run(STAND, 'run', IMAGE, str(place()[0]), 's.txt', '--sync', 'none', '--device', str(place()[1])); print('    a small file →', r.returncode, (r.stdout + r.stderr).strip())
    elif 'windows' in MORE:  # Windows makes its own partition smaller
        r = part('attach vdisk', 'select partition 1', f'shrink desired={2000 - AT}'); print('   ', ' '.join(r.stdout.split())[-120:]); detach()
    elif 'quiet' in MORE:  # nobody has looked at the disk in between
        stand('resize', AT); table(AT * MB)
    else:
        n = AT or least(); resize(n, was)
    attach(); now = old(); print('    earlier states of files:', 'the same' if now == kept else now); detach()
    return bad + (now != kept)


code = {'sizes': sizes, 'full': full, 'cuts': lambda: cuts(False), 'moving': lambda: cuts(True), 'snapshots': snapshots}[WHAT]()
print('VERDICT:', 'DAMAGE' if code else 'clean'); sys.exit(2 if code else 0)

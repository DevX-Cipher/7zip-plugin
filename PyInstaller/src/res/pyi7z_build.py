# Build helper. Embedded in the plugin DLL as resource 9003, unpacked to TEMP at run time.
# Standard library only: the target PC needs Python, not PyInstaller.
import ast, importlib.util, marshal, os, struct, sys, sysconfig, traceback, zipfile, zlib
from importlib.machinery import PathFinder, EXTENSION_SUFFIXES

WIN = sys.platform == 'win32'
BASE = ['_collections_abc', '_weakrefset', 'abc', 'codecs', 'collections', 'copyreg', 'encodings', 'enum',
        'functools', 'genericpath', 'io', 'heapq', 'keyword', 'linecache', 'locale', 'ntpath', 'operator', 'os',
        'posixpath', 're', 'reprlib', 'stat', 'traceback', 'types', 'weakref', 'warnings',
        'sre_compile', 'sre_constants', 'sre_parse']
SKIP_DIRS = {'__pycache__', 'test', 'tests', 'idle_test'}

modules = {}   # name -> (source path or None, is_package)   -> PYZ
binaries = {}  # path inside exe -> source file
datas = {}     # path inside exe -> source file
seen, whole, queue = set(), set(), []


def find(name):
    parent, _, _ = name.rpartition('.')
    path = None
    if parent:
        path = modules.get(parent, (None, False, None))[2]
        if path is None:
            return None
    try:
        return PathFinder.find_spec(name, path)
    except (ImportError, ValueError, OSError):
        return None


def add(name):
    """Collect one module (parents first)."""
    if not name or name in seen:
        return
    parent = name.rpartition('.')[0]
    if parent:
        add(parent)
    if name in seen:
        return
    seen.add(name)
    if name in sys.builtin_module_names:
        return
    spec = find(name)
    if spec is None:
        return
    locations = list(spec.submodule_search_locations or []) or None
    origin = spec.origin if spec.origin and os.path.isfile(spec.origin) else None
    if origin and origin.endswith(tuple(EXTENSION_SUFFIXES)):
        rel = name.split('.')[:-1] + [os.path.basename(origin)]
        binaries[os.path.join(*rel)] = origin
        return
    if origin and not origin.endswith(('.py', '.pyw')):
        return
    modules[name] = (origin, locations is not None, locations)
    if origin:
        queue.append((name, origin, locations is not None))
    # Installed packages often import dynamically or ship data files: take everything.
    top = name.split('.')[0]
    if locations and top not in whole and any('-packages' in p for p in locations):
        whole.add(top)
        for folder in locations:
            take_package(name, folder)


def take_package(pkg, folder):
    for entry in os.scandir(folder):
        if entry.is_dir():
            if entry.name not in SKIP_DIRS and entry.name.isidentifier():
                add(pkg + '.' + entry.name)
            elif entry.name not in SKIP_DIRS:
                take_tree(entry.path, os.path.join(*pkg.split('.'), entry.name))
            continue
        stem = entry.name.split('.')[0]
        if entry.name.endswith(('.py', *EXTENSION_SUFFIXES)):
            if stem not in ('__init__', '__main__'):
                add(pkg + '.' + stem)
        elif not entry.name.endswith(('.pyc', '.pyi')):
            datas[os.path.join(*pkg.split('.'), entry.name)] = entry.path


def take_tree(folder, dest, target=None):
    target = datas if target is None else target
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d != '__pycache__']
        for f in files:
            full = os.path.join(root, f)
            target[os.path.normpath(os.path.join(dest, os.path.relpath(full, folder)))] = full


def read_code(path, filename):
    with open(path, 'rb') as f:
        return compile(f.read(), filename, 'exec', dont_inherit=True)


def scan(name, path, is_pkg):
    try:
        with open(path, 'rb') as f:
            tree = ast.parse(f.read())
    except (SyntaxError, ValueError):
        return
    package = name if is_pkg else name.rpartition('.')[0]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                add(a.name)
        elif isinstance(node, ast.ImportFrom):
            target = node.module or ''
            if node.level:
                parts = package.split('.')
                parts = parts[:len(parts) - node.level + 1]
                target = '.'.join(parts + ([target] if target else []))
            add(target)
            for a in node.names:
                if a.name != '*' and target:
                    add(target + '.' + a.name)
        elif (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
              and isinstance(node.args[0].value, str)
              and getattr(node.func, 'attr', getattr(node.func, 'id', '')) in ('import_module', '__import__')
              and not node.args[0].value.startswith('.')):
            add(node.args[0].value)


def drain():
    while queue:
        scan(*queue.pop())


def python_runtime():
    if WIN:
        lib = 'python%d%d.dll' % sys.version_info[:2]
        folders = [sys.base_prefix, os.path.dirname(sys.executable), os.path.join(os.environ['SystemRoot'], 'System32')]
        for dll in (lib, 'python3.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'):
            for d in folders:
                if os.path.isfile(os.path.join(d, dll)):
                    binaries[dll] = os.path.join(d, dll)
                    break
        dll_dir = os.path.join(sys.base_prefix, 'DLLs')   # libssl, libffi, sqlite3, tcl/tk ...
        if os.path.isdir(dll_dir):
            for f in os.listdir(dll_dir):
                if f.lower().endswith('.dll'):
                    binaries[f] = os.path.join(dll_dir, f)
    else:  # only used for testing the helper
        lib = sysconfig.get_config_var('INSTSONAME')
        for d in (sysconfig.get_config_var('LIBDIR'), os.path.join(sys.base_prefix, 'lib')):
            if lib and os.path.isfile(os.path.join(d, lib)):
                binaries[lib] = os.path.join(d, lib)
                break
    if lib not in binaries:
        raise RuntimeError('Python shared library not found: %s' % lib)
    return lib


def package_extras():
    """Metadata and companion DLL folders of the installed packages we took."""
    try:
        from importlib import metadata
        owners = metadata.packages_distributions()
        for top in list(whole):
            for dist in owners.get(top, []):
                info = str(getattr(metadata.distribution(dist), '_path', ''))
                if os.path.isdir(info):
                    take_tree(info, os.path.basename(info))
    except Exception as e:
        print('[pyi7z] metadata skipped:', e)
    for folder in [p for p in sys.path if '-packages' in p]:
        for top in whole:
            libs = os.path.join(folder, top + '.libs')
            if os.path.isdir(libs):
                take_tree(libs, top + '.libs', binaries)
        extra = os.path.join(folder, 'pywin32_system32')
        if os.path.isdir(extra) and whole & {'win32com', 'win32comext', 'pythonwin'} or \
                os.path.isdir(extra) and any(os.path.basename(b).startswith(('win32', '_win32')) for b in binaries):
            take_tree(extra, 'pywin32_system32', binaries)


TK_HOOK = '''import os, sys
for _var, _dir in (('TCL_LIBRARY', '_tcl_data'), ('TK_LIBRARY', '_tk_data')):
    os.environ[_var] = os.path.join(sys._MEIPASS, _dir)
'''


def collect_tk():
    import tkinter
    tcl = tkinter.Tcl()
    tcl_dir = tcl.eval('info library')
    tk_dir = os.path.join(os.path.dirname(tcl_dir), 'tk%s' % tkinter.TkVersion)
    take_tree(tcl_dir, '_tcl_data')
    take_tree(tk_dir, '_tk_data')
    modules_dir = os.path.join(os.path.dirname(tcl_dir), 'tcl8')
    if os.path.isdir(modules_dir):
        take_tree(modules_dir, 'tcl8')


def pyc_bytes(code):
    return importlib.util.MAGIC_NUMBER + b'\0' * 12 + marshal.dumps(code)


def make_pyz():
    body, toc, offset = [], [], 17
    for name, (path, is_pkg, _) in sorted(modules.items()):
        if name.split('.')[0] in BASE:
            continue
        if path is None:                      # namespace package
            toc.append((name, (3, offset, 0)))
            continue
        filename = os.path.join(*name.split('.'), '__init__.py') if is_pkg else os.path.join(*name.split('.')) + '.py'
        try:
            blob = zlib.compress(marshal.dumps(read_code(path, filename)), 6)
        except (SyntaxError, ValueError):
            print('[pyi7z] skipped (does not compile):', name)
            continue
        toc.append((name, (1 if is_pkg else 0, offset, len(blob))))
        body.append(blob)
        offset += len(blob)
    header = b'PYZ\0' + importlib.util.MAGIC_NUMBER + struct.pack('!i', offset)
    return header.ljust(17, b'\0') + b''.join(body) + marshal.dumps(toc)


def write_pkg(out, entries, pylib):
    toc = b''
    with open(out, 'wb') as f:
        for name, typ, data, compress in entries:
            pos, size = f.tell(), len(data)
            if compress:
                data = zlib.compress(data, 9)
            f.write(data)
            raw = name.encode('utf-8')
            n = len(raw) + 1
            n += -(18 + n) % 16
            toc += struct.pack('!IIIIBc%ds' % n, 18 + n, pos, len(data), size, compress, typ.encode(), raw)
        start = f.tell()
        f.write(toc)
        f.write(struct.pack('!8sIIII64s', b'MEI\014\013\012\013\016', start + len(toc) + 88, start, len(toc),
                            sys.version_info[0] * 100 + sys.version_info[1], pylib.encode('ascii')))


def main():
    argv = sys.argv[1:]
    if argv and argv[0].startswith('@'):
        with open(argv[0][1:], encoding='utf-8') as f:
            argv = f.read().splitlines()
    opts, paths, user_data = {}, [], []
    for a in argv:
        key, _, value = a.partition('=')
        if key == '--path':
            paths.append(value)
        elif key == '--data':
            user_data.append(value.split('|', 1))
        elif value:
            opts[key] = value
    if WIN and sys.maxsize <= 2**32:
        raise RuntimeError('A 64-bit Python is required (the embedded bootloader is 64-bit).')

    main_py = opts['--main']
    extra = os.environ.get('PYI7Z_SRCDIR')     # folder of the clicked script (right-click menu)
    if extra:
        paths.append(extra)
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path[:] = [os.path.dirname(main_py)] + paths + [p for p in sys.path if p and os.path.abspath(p) != here]

    for name in BASE:
        add(name)
        if name in modules and modules[name][1]:
            take_package(name, modules[name][2][0])
    for name in ('struct', 'zlib', '_struct', '_strptime', '_py_abc'):
        add(name)
    drain()
    queue.append(('__main__', main_py, False))
    drain()

    pylib = python_runtime()
    scripts = []
    if 'tkinter' in modules:
        collect_tk()
        scripts.append(('pyi7z_rth_tk', compile(TK_HOOK, 'pyi7z_rth_tk.py', 'exec')))
    package_extras()
    for rel, path in user_data:
        datas[os.path.normpath(rel)] = path

    base_zip = os.path.join(here, 'base_library.zip')
    with zipfile.ZipFile(base_zip, 'w') as z:
        for name, (path, is_pkg, _) in sorted(modules.items()):
            if name.split('.')[0] in BASE and path:
                arc = name.replace('.', '/') + ('/__init__.pyc' if is_pkg else '.pyc')
                z.writestr(arc, pyc_bytes(read_code(path, arc[:-1])))
    datas['base_library.zip'] = base_zip

    def load(path):
        with open(path, 'rb') as f:
            return f.read()

    loader = opts['--loader']
    entries = [('PYZ.pyz', 'z', make_pyz(), 0),
               ('struct', 'm', marshal.dumps(read_code(modules['struct'][0], 'struct.py')), 1)]
    for name in ('pyimod01_archive', 'pyimod02_importers', 'pyimod03_ctypes', 'pyimod04_pywin32'):
        code = read_code(os.path.join(loader, name + '.py'), name + '.py')
        entries.append((name, 'm', marshal.dumps(code), 1))
    boot = read_code(os.path.join(loader, 'pyiboot01_bootstrap.py'), 'pyiboot01_bootstrap.py')
    entries.append(('pyiboot01_bootstrap', 's', marshal.dumps(boot), 1))
    script = os.path.splitext(os.path.basename(main_py))[0]
    scripts.append((script, read_code(main_py, script + '.py')))
    entries += [(n, 's', marshal.dumps(c), 1) for n, c in scripts]
    entries += [(n, 'b', load(p), 1) for n, p in sorted(binaries.items())]
    entries += [(n, 'x', load(p), 1) for n, p in sorted(datas.items()) if n not in binaries]
    write_pkg(opts['--out'], entries, pylib)
    print('[pyi7z] ok: %d modules, %d binaries, %d data files' % (len(modules), len(binaries), len(datas)))


if __name__ == '__main__':
    try:
        sys.stdout.reconfigure(errors='replace')
        main()
    except BaseException:
        print('[pyi7z] build failed:\n' + traceback.format_exc())
        sys.exit(1)

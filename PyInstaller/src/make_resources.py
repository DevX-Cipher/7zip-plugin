# Run ONCE on your development PC, before building the DLL:
#   py -m pip install pyinstaller
#   py make_resources.py
# It fills .\res and writes pyi7z_resources.rc. Add that .rc to your Visual Studio project.
import os, shutil, sys
import PyInstaller

here = os.path.dirname(os.path.abspath(__file__))
pi = os.path.dirname(PyInstaller.__file__)
boot = os.path.join(pi, 'bootloader', 'Windows-64bit-intel')
loader = os.path.join(pi, 'loader')

files = [(9001, os.path.join(boot, 'run.exe')),
         (9002, os.path.join(boot, 'runw.exe')),
         (9003, os.path.join(here, 'pyi7z_build.py'))]
files += [(i, os.path.join(loader, n + '.py')) for i, n in enumerate(
    ['pyimod01_archive', 'pyimod02_importers', 'pyimod03_ctypes', 'pyimod04_pywin32', 'pyiboot01_bootstrap'], 9011)]

missing = [p for _, p in files if not os.path.isfile(p)]
if missing:
    sys.exit('Missing files:\n' + '\n'.join(missing))

os.makedirs(os.path.join(here, 'res'), exist_ok=True)
lines = []
for rid, path in files:
    name = os.path.basename(path)
    shutil.copyfile(path, os.path.join(here, 'res', name))
    lines.append('%d RCDATA "res/%s"' % (rid, name))
with open(os.path.join(here, 'pyi7z_resources.rc'), 'w') as f:
    f.write('\n'.join(lines) + '\n')
print('Wrote pyi7z_resources.rc (PyInstaller %s). Now rebuild the DLL.' % PyInstaller.__version__)

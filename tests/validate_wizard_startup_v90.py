"""Portable source contracts; not PowerShell/WinForms execution."""
from pathlib import Path
import re
r=Path(__file__).resolve().parents[1]
w=(r/'setup/wizard.ps1').read_text(encoding='utf-8-sig')
s=(r/'setup/Setup.cs').read_text()
assert w.startswith('param([switch]$ValidateLayout)\n')
assert re.search(r'^\$running\.AutoScrollMinSize=New-Object Drawing\.Size\(744,670\)$',w,re.M)
assert 'Drawing.Size(744,670) 10' not in w
for line in w.splitlines():
    if 'AutoScrollMinSize=New-Object' in line:
        assert re.search(r'AutoScrollMinSize=New-Object Drawing\.Size\(\d+,\d+\)(?:;|$)',line),line
block=w.split('if($ValidateLayout){',1)[1].split('$form.Add_Shown',1)[0]
assert 'Show-Page $pageName' in block and 'Set-Stage $stageIndex' in block and 'exit 0' in block
assert 'Start-Operation' not in block and 'Update-State' not in block
assert 'start.RedirectStandardError=true;' in s and 'StandardError.ReadToEndAsync()' in s
assert s.index('StandardError.ReadToEndAsync()')<s.index('child.WaitForExit();')
assert 'if(validateLayout)start.Arguments+=" -ValidateLayout";' in s
assert 'Wizard log: ' in s and '--check-wizard-layout' in s
print('PASS: startup argument regression, no-install layout smoke-test wiring and PowerShell error reporting (source only).')

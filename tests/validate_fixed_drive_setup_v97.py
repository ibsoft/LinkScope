"""Static source contracts, not actual Windows registry writes."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]
s=(r/'setup/RemoteSetup.cs').read_text()
p=s.split('static void ProvisionFileManagerPolicy',1)[1].split('static void ProvisionTransferWorkspace',1)[0]
assert 'RegistryView.Registry64' in p
assert 'baseKey.OpenSubKey(keyPath,true)' in p and 'baseKey.CreateSubKey' in p
assert 'acl.AreAccessRulesProtected' in p and 'RegistryRights.ReadKey' in p
assert p.index('if(!serviceRead)throw')<p.index('key.SetValue("ReadAllFixedDrives",1,RegistryValueKind.DWord)')
assert 'key.GetValueKind("ReadAllFixedDrives")!=RegistryValueKind.DWord' in p
assert 'object.Equals(key.GetValue("ReadAllFixedDrives"),1)' in p
assert 'key.SetValue("EnableTransferWrites",1,RegistryValueKind.DWord)' in p and 'object.Equals(key.GetValue("EnableTransferWrites"),1)' in p and 'catch(' not in p
assert s.index('ProvisionFileManagerPolicy(log);')<s.index('RemoteStep(log,"start and verify service")')
assert not (r/'src/LicenseTrust.cs').exists()
print('PASS: V97 protected 64-bit policy creation/update, readback, failure propagation and restricted workspace write-policy enablement (static).')

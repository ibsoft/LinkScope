> V91 update: see [FILE-EXCHANGE-V91.md](../FILE-EXCHANGE-V91.md) for the read-only local file exchange and current acceptance criteria. The V87 notes below are historical.

# LinkScope V87 — isolated Remote Management service foundation (local pilot)

This phase creates an independent native C# / .NET Framework 4.8 Windows service, with its own Visual Studio solution and virtual service account. It reuses the exact V86 signed-license format and public trust source, polls the existing activated license read-only every 30 seconds, and records transitions plus a five-minute heartbeat in the Windows Application log. Entitlement status is not authentication. There are deliberately **no** HTTP/WebSocket listeners, remote clients, file operations, capture, input injection, user-session agents, firewall changes, scheduled tasks or remote operation grants. HTTPS, MFA, session authentication and secure IPC must be implemented and verified before exposing a network listener. This narrows the original V87 roadmap to an isolated local foundation; do not treat it as a usable remote management feature or a production-certified release.

## Build and activate

1. Keep the existing publisher signing key. Export your public `LicenseTrust.cs` from Publisher Studio and replace `src\LicenseTrust.cs` in this archive, just as in V86. Do not copy any private key into this repository. A blank trust source intentionally refuses all licenses. If your currently installed V86 already trusts that same public key, no reissue is required.
2. Open `remote\LinkScope.RemoteService.sln` in Visual Studio, Release / x64, and Build. Output: `remote\bin\Release\LinkScope.RemoteService.exe`. Requires .NET Framework 4.8 targeting pack and Windows. The existing main solution/build/installer is unchanged and does not include or install this service. If rebuilding the main application, use the same exported public key. The main activation UI still reports that the functional remote modules are not installed; this is intentional.
3. Activate a valid signed license in the existing LinkScope HTTPS activation page first. The service uses the same `%ProgramData%\LinkScope\settings\remote-license.json` file (JSON string containing the LS1 token); it never writes or duplicates it. `--check-license` checks in the *caller's* identity only; it is not evidence that the actual service has access.
4. On an isolated Windows test host, open elevated **64-bit Windows PowerShell 5.1**, `cd remote`, and run the commands below. The script requires the activated license to exist, creates a new protected binary directory under Program Files, registers the Application event source, creates the service under `NT SERVICE\LinkScopeRemote` with manual startup, and grants only explicit read access to the license file and traverse/read-attributes on its two parent directories (not inherited). It does not change the existing LinkScope service identity. It refuses to overwrite a registered service or directory. It does not start the service.

```powershell
.\Manage-RemoteService.ps1 -Action Install
.\Manage-RemoteService.ps1 -Action Start
.\Manage-RemoteService.ps1 -Action Status
```

Event 8700 means service starting, 8701 is an entitlement check, 8702 is service stopped. Check SCM running state and a recent 8701 after the latest start. A stale event is not live health. No token, customer, machine GUID or private key is written to events. `verified` means a license was valid when checked, not that remote control works. If renewal or main setup removes the explicit file access ACL, use `-Action GrantLicenseRead` as administrator; the service will fail closed in the meantime. Domain policy may block service logon or event log access; do not elevate to LocalSystem to work around it.

## Rollback

```powershell
.\Manage-RemoteService.ps1 -Action Stop
.\Manage-RemoteService.ps1 -Action Uninstall
```

This stops/removes only LinkScopeRemote and removes explicit rules for that service SID from the three paths. Event history and the dedicated binary directory are retained. The installer is intentionally a pilot script, not integrated into LinkScopeSetup. It is not transactional: if install fails after partial provisioning, inspect the SCM, event source, ACLs and dedicated binary directory before retrying; do not delete the main LinkScope installation. Never remove the publisher key, activation license, quarantine or main settings. To reinstall, remove the retained dedicated Remote Management directory manually after verifying the service is gone. Keep this release on a test host until native acceptance is completed.

## Native acceptance (not executed in Linux)

- Compile both solutions with your real public key and compare the old V86 endpoint operation before/after.
- Verify service identity in SCM and process session ID 0, no administrator membership, no network listener, no access to the main configuration or quarantine vault; verify exact license file access and no write access.
- Check valid, missing, wrong-machine, tampered, expired and unconfigured license. Use controlled fixtures on a lab machine only. Recheck after a renewal and a reboot (manual service should remain stopped). Never manipulate production time or license storage for tests.
- Stop/restart the remote foundation; verify original LinkScope, ClamAV, USN, quarantine and dashboard continue independently. Confirm event log write/read, event freshness, bounded rechecks and clean stop.
- Check negative installation cases (wrong identity, existing directory/service, reparse points, ACL denial), uninstall and verify only the dedicated SID rules were removed. Test with actual Windows Server target builds and GPO. No listener or remote operations should exist in every state.
- Next phase: design authenticated transport and admin MFA, implement authorization and encrypted communications, then the scoped File Manager. No actual remote operations until the required gates pass.

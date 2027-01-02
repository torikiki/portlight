# Portlight

A portable network monitor and Windows Firewall manager for **Windows 10 and 11 x64**. See which programs have open TCP connections, inspect their remote endpoints and review firewall rules in one native window.

**2.8.2 beta** · [User guide](docs/START-HERE.txt) · [Build and test notes](BUILD.txt) · [Licence](LICENSE)

![Portlight dashboard with adapter speeds, connection direction and top apps](docs/dashboard.png)

## Direction and network lockdown

Select **Incoming**, **Outgoing** or **Unknown** on the dashboard or in Connections. Each TCP session is classified by its initiator when Windows exposes the handshake. Search and direction apply before grouping.

On **Dashboard**, **Connections** or the tray menu, choose **Block all incoming** or **Block all outgoing**. Both shortcuts open **Lockdown** with **Internet + LAN** and **5 min** selected, even after a previous persistent block. They cover the entire PC regardless of search or direction filters. Review the settings before you confirm. To block both ways, select **Both directions**.

Incoming covers connections initiated by other devices. Replies to requests from this PC can still arrive. Outgoing covers connections initiated by this PC. Choose **Internet only** to keep most local devices reachable. Internet only uses address ranges, so private proxies or VPNs can relay traffic and public LAN addresses may be blocked.

Timed blocks last 5, 15, 30 or 60 minutes and end on Quit. Persistent Windows Firewall rules survive restart. Use **Restore connectivity** to end lockdown without resetting existing policy. Apply only at the local PC. Read [recovery instructions](docs/START-HERE.txt) before testing. Live enforcement and recovery still require Windows validation.

![Portlight lockdown options](docs/lockdown.png)

![Portlight Connections showing eight TCP sessions grouped on one row and a second group expanded into three individual sessions](docs/connections.png)

*The previews use simulated traffic and the application's layout code.*

## Explore your connections

1. Open **Apps** and select a program. Choose **Connections** to see its remote addresses.
2. Click a numbered arrow to expand a group. Portlight groups sessions by direction, executable path, remote IP and port. When the path is unavailable, the process ID keeps different owners separate.
3. Select **Individual** for a flat list. Portlight remembers the view. Press `/` to search, `Enter` to inspect a selected row and `Esc` to clear the search.
4. Choose **Enable rates** to measure TCP uploads and downloads. An asterisk marks a partial sum. A dash means no reading. An open connection can be idle.

Portlight samples TCP every two seconds, so short connections can go unseen. **Sockets** shows listening TCP ports and local UDP ports. **History** keeps up to 1,500 TCP events in memory for the current session. Network names come from a bundled IPtoASN snapshot. Optional reverse DNS sends lookups to your configured resolver.

## Run Portlight

Download **Portlight-Windows-x64** from [Releases](https://github.com/torikiki/portlight/releases) and extract the ZIP before launching. Builds of the latest `main` are under **Artifacts** in [GitHub Actions](https://github.com/torikiki/portlight/actions/workflows/build.yml), which requires signing in to GitHub. The **Code → Download ZIP** option gives you the source files for building locally.

Start `Portlight.exe` as a regular user. The app asks for administrator permission for specific actions. Closing the window hides it in the tray. Choose **Quit** to stop monitoring or before switching versions.

The executable is unsigned. The source includes the icon, Windows manifest and offline data. No installer, background service or custom driver is required.

### Build on Windows

Install [Go](https://go.dev/dl/) 1.26.6 or a compatible newer toolchain. From a terminal in the project folder, run the following commands.

```powershell
go build -buildvcs=false -trimpath -ldflags="-s -w -H=windowsgui" -o Portlight.exe .
.\Portlight.exe
```

### Build on Linux for Windows

```sh
go test -buildvcs=false -race ./...
GOOS=windows GOARCH=amd64 go vet -buildvcs=false ./...
GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w -H=windowsgui" -o Portlight.exe .
```

The [build notes](BUILD.txt) cover resource generation, Windows-only smoke tests and a manual validation plan. Portable tests exercise synthetic connections, rule handling, group selection and layout. GitHub Actions also runs the Windows-only tests on a Windows runner. Live firewall enforcement, prompts and native rendering still need Windows validation.

## Before changing network access

- **Disconnect** ends a selected established IPv4 TCP session. **Disconnect group** rechecks the selected sessions before acting. An app can reconnect.
- **Block app**, **Block IP** and **Block endpoint** create persistent outbound rules in Windows Firewall. Review the scope at confirmation. Use **Rules** to inspect or remove a block.
- **Export policy** saves the entire local firewall policy. Keep backups private. Restoring a policy can replace unrelated rules and profile settings.
- **Ask mode** is experimental. It can interrupt active connections, including remote access and calls. Test it locally when a network interruption is safe. See the [user guide](docs/START-HERE.txt) for scope, limits and recovery.

## Contributing

Include the Windows version, Portlight version and steps to reproduce when reporting a bug. Remove private addresses, program paths and account names from screenshots. Please keep policy backups and traffic captures out of issues and pull requests.

For changes to grouping or firewall controls, include a test using synthetic data. Run the portable tests before submitting a pull request. Describe any Windows checks you performed.

## Licence

Copyright 2026 Massimiliano Caudullo. The [Portlight Source-Available License](LICENSE) combines Apache License 2.0 with the Commons Clause v1.0 condition. See [NOTICE](NOTICE) for the bundled data, flag icons and Go licence information.

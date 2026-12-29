# Host platforms

Ubuntu and Arch Linux use kernel WireGuard, per-peer VXLAN, BIRD, and systemd.
Arch uses its current packages, `/etc/bird.conf`, `bird.service`, and
`sshd.service`. Enrollment performs a full `pacman -Syu`; partial upgrades are
not supported. AppArmor integration applies only when its profile exists.

macOS uses the same mesh: BoringTun on `utun`, per-peer VXLAN on `feth`, and
bundled upstream Babel. The agent owns the workers, interfaces, route filters,
and recovery journals. It advertises only the machine's stable IPv4/IPv6 addresses.
Route readiness checks the source address selected by an ordinary unbound socket.

| Capability | Ubuntu / Arch | macOS |
| --- | --- | --- |
| Enrollment, API keys, OAuth, SSH | Yes | Yes |
| Mesh leaf, stable IPv4/IPv6, managed upgrades | Yes | Implemented; native acceptance pending |
| Optional inbound certificate SSH | Yes | Remote Login must be enabled |
| Internet tunnel, egress gateway, hub, direct gateway | Yes | Unsupported |
| Managed SSH lockdown | Yes | Unsupported |

Mac enrollment does not manage DNS, Internet default routes, global forwarding,
or firewall rules. Unsupported operations fail before mutation. WireGuard keys
are generated in Rust; networking needs no Homebrew services or separately
configured daemons. The helper sources and licenses ship with the Cargo package.

Browser handoff uses `/usr/bin/open` without linking AppKit, so a Homebrew
`DYLD_LIBRARY_PATH` cannot replace Apple ImageIO libraries during aegis startup.

Install the CLI with `cargo install --locked aegis-tool`, then enroll with the
invitation supplied by your administrator. Apple command-line developer tools
are needed to build it. If inbound SSH is selected, enrollment guides enabling
Remote Login and verifies that sshd actually reads the certificate configuration.
It does not enable unrestricted disk access or disable ordinary SSH authentication.

File transfers require rsync 3.2 or newer on both machines. Linux enrollment
installs it. On macOS, use `brew install rsync`; Aegis uses Homebrew's native
Intel or Apple Silicon path and reports a missing or outdated installation before
starting a transfer. The OS-supplied older rsync is not used.

Mac system files live under `/Library/PrivilegedHelperTools` and
`/Library/LaunchDaemons`; state lives under `/private/var/lib/aegis`.
`aegis-agent.plist` owns both local sockets. Capulus upgrades run in independent
launchd jobs and retain their status and installation journals across agent restarts.
Unenrollment stops the service and removes recorded Aegis resources. It retains
Remote Login, ordinary host SSH keys, unrelated interfaces, and shared Capulus state.

Intel is the first native acceptance target. Compilation does not establish a
minimum supported macOS version; record the actual model and OS during
[native validation](../aegis-tool/tests/PLATFORMS.md). No Mac release is claimed tested yet.

Package references: [BIRD](https://archlinux.org/packages/extra/x86_64/bird/files/),
[OpenSSH](https://archlinux.org/packages/core/x86_64/openssh/files/),
[iptables](https://archlinux.org/packages/core/x86_64/iptables/),
[Apple developer tools](https://developer.apple.com/documentation/xcode/installing-the-command-line-tools/).

## Linux derivatives and host firewalls

Aegis checks the distribution ID first, then the whitespace-separated ID_LIKE
families in order. The first exact Ubuntu or Arch match selects that platform's
prerequisites and service layout. For example, Omarchy uses Arch. A Debian-only
identity is insufficient. Derivatives need the same packages and system services
as their parent, including x86-64 for Arch.

For Linux meshes with a default-deny host firewall, allow these inbound packets.

| Interface | Traffic |
| --- | --- |
| WireGuard mesh interface, normally wg-aegis | IPv4 UDP destination 4789 for VXLAN |
| Each managed agx peer interface | IPv6 UDP destination 6696 from fe80::/10 for Babel |
| Hub underlay | UDP to the configured WireGuard endpoint port |

Leaves initiate WireGuard sessions. They need stateful return traffic and no
public listener exception. Keep application policy, including SSH access, under
operator control. Never expose VXLAN or Babel on the public interface.

Enrollment and agent reconciliation maintain runtime rules marked
`aegis-mesh-v1:` in active UFW user chains, native nftables input filter chains
with a drop policy and the standard firewalld nftables input chain. Unenrollment
removes these rules. A firewall reload can clear them until the next reconcile.
Explicit denials, exclusive firewalld ownership and custom zone policies can
still require operator rules. Check both peers with `sudo wg show` and
`sudo birdc show babel neighbors`. A persistent metric of 65535 with recent
handshakes indicates one-way overlay loss. Check the ports above and run
`aegis advanced reconcile` after correcting policy.

## Recovering an installed macOS worker

Use the recovery helper for managed Macs through 0.5.6. Earlier workers can
fail on signed Directory Services IDs, unreadable Cargo registry links or
build cleanup before installing the new release. The ordinary updater
starts the worker from the installed agent. For this one upgrade, stage the
published CLI as a separate root-owned executable and select it explicitly.
Run from a trusted account with the Apple developer tools and Rust installed.
Leave the installed agent and its files intact. Keep a local console open.
The [recovery helper](../tools/migrations/recover-macos-0.5.7.sh) performs
the steps below and prints the matching job diagnostics if the upgrade fails.
It accepts an optional SSH host alias for a final connectivity check.

```sh
cargo install --locked --force --registry crates-io --root "$HOME/.cargo" --version '=0.5.7' aegis-tool
sudo /usr/bin/install -o root -g wheel -m 0755 "$HOME/.cargo/bin/aegis" /private/var/root/aegis-recovery
sudo /private/var/root/aegis-recovery advanced redeploy --recover-worker --version 0.5.7 --wait
```

The trusted worker schedules the usual launchd transaction. Capulus builds
the exact same version from crates.io under the isolated account and checks
the manifest, restart, and both health protocols. No changes to the build
account, ACLs or 0711 directory modes are needed. If interrupted, leave the
staged worker in place until the job has finished. Inspect the reported job
with `aegis advanced redeploy-status JOB --json` and its private log with
`sudo tail -100 /private/var/lib/capulus/jobs/aegis/JOB.log`.

After success, verify both versions and remove only the temporary worker.

```sh
"$HOME/.cargo/bin/aegis" --version
/Library/PrivilegedHelperTools/aegis --version
sudo /bin/rm /private/var/root/aegis-recovery
```

Subsequent updates use `aegis advanced redeploy --wait`. After reboot, check
system DNS resolution, mesh SSH and the absence of persistent tentative IPv6
addresses on the Aegis feth links.

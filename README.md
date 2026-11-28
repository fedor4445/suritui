# suritui has moved

**suritui is now `vbsd-ids`, part of [vbsd](https://github.com/fedor4445/vbsd), a FreeBSD router toolkit.**

This repository is archived and gets no more changes. The `suritui` crate on crates.io is yanked.

New code, fixes and issues: **https://github.com/fedor4445/vbsd** (the [`vbsd-ids`](https://github.com/fedor4445/vbsd/tree/main/vbsd-ids) folder).

## What changed

Nothing in what the program does: it is still the terminal UI for Suricata alerts and rules on a
FreeBSD router, read-only over ssh or local with a small sudo helper. Since the rename it also picked
up a screen to choose the capture cards, home networks, and extra Suricata instances per network.
The other tools of the toolkit look after the router's network, firewall, VPN, DHCP, DNS and devices.

## Moving from suritui

Build `vbsd-ids` from the new repository and run its installer, as before:

```
git clone https://github.com/fedor4445/vbsd
cd vbsd/vbsd-ids
cargo build --release
sudo sh contrib/freebsd/install.sh ACCOUNT
```

Nothing you set up is lost:

- the installer replaces the old suritui programs and its sudoers entry;
- `~/.config/suritui/config.toml` and `~/.local/share/suritui/rules` are still used until the new
  `vbsd-ids` folders exist;
- rules you disabled or enabled stay as they are (they live in Suricata's own `disable.conf` and
  `enable.conf`), and suppressions suritui wrote in `threshold.config` can still be removed from the
  new program;
- `uninstall.sh` removes either name.

For remote mode only (reading alerts from another machine), the program alone is enough:
`cargo install --locked --path vbsd-ids` from the clone.

Old backups and logs (`/var/backups/suritui`, `/var/log/suritui-admin.log`) stay where they are for
you to delete.

## License

BSD-2-Clause, as before.

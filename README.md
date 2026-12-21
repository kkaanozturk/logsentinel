# logsentinel

Zero-dependency log anomaly and brute-force detector for **Linux SSH** (`auth.log`), **Nginx/Apache** access logs, and **Windows Security Event Logs** (`EventID 4625`), with one-command UFW & Windows `netsh` blocklist export.

## Quick Start

```bash
# Detect SSH brute-force and print UFW deny rules
python -m logsentinel /var/log/auth.log --type ssh --threshold 5 --format ufw

# Detect suspicious web probes in JSON
python -m logsentinel /var/log/nginx/access.log --type web --format json

# Detect Windows 4625 failed logons and generate netsh firewall rules
python -m logsentinel security-events.log --type windows --format netsh
```

## License

MIT

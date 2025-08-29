# Unifi Cyberprotect Blocklist Manager

A Python-based tool to download, process, and convert various blocklist formats into Unifi Cyberprotect's simple hosts format (one domain per line).

## Features

- **Multi-format support**: AdBlock, hosts files, and domain lists
- **Configurable sources**: Easy YAML configuration for blocklist sources
- **Automatic deduplication**: Removes duplicate domains across all lists
- **Whitelist/blacklist support**: Custom allow/block lists
- **Backup and validation**: Automatic backups and output validation
- **Scheduling ready**: Cron-friendly update scripts
- **Retry logic**: Robust downloading with retry mechanisms

## Quick Start

### Prerequisites

- Python 3.13 or higher
- [uv](https://docs.astral.sh/uv/) (recommended) or pip

### Installation

```bash
# Clone the repository
git clone <your-repo-url>
cd unifi-blocklist-manager

# Install with uv (recommended)
uv sync

```

### Basic Usage

1. **Configure your blocklists** in `config.yml`
2. **Run the generator**:

   ```bash
   python blocklist_manager.py
   ```

3. **Import the generated `unifi_blocklist.txt`** into Unifi Cyberprotect

## Configuration

The `config.yml` file controls all aspects of blocklist processing:

### Blocklist Sources

```yaml
blocklists:
  - name: "EasyList"
    url: "https://easylist.to/easylist/easylist.txt"
    type: "adblock"  # adblock, hosts, domains, or local
    enabled: true
    description: "Primary ad blocking filter list"
```

### Supported Types

- **`adblock`**: AdBlock format (EasyList, uBlock filters)
- **`hosts`**: Hosts file format (`0.0.0.0 domain.com`)
- **`domains`**: Simple domain lists (one per line)
- **`local`**: Local files on your system

### Processing Options

```yaml
processing:
  deduplicate: true    # Remove duplicates
  sort: true          # Sort output alphabetically
  validate: true      # Basic domain validation
  whitelist:          # Never block these domains
    - "example.com"
  blacklist:          # Always block these domains
    - "malicious-site.com"
```

## Scripts

### Main Script: `blocklist_manager.py`

```bash
# Basic usage
uv run python blocklist_manager.py

# Custom config file
uv run python blocklist_manager.py -c custom_config.yml

# Verbose output
uv run python blocklist_manager.py -v
```

### Update Script: `update_blocklists.py`

Enhanced script with logging, backups, and validation:

```bash
# Standard update
uv run python update_blocklists.py

# Dry run (no changes made)
uv run python update_blocklists.py --dry-run

# Cron mode (minimal output)
uv run python update_blocklists.py --cron
```

## File Structure

```sh
unifi-blocklist-manager/
├── config.yml              # Main configuration
├── blocklist_manager.py     # Main processing script
├── update_blocklists.py     # Update script with logging
├── pyproject.toml          # Project configuration
├── custom_domains.txt      # Optional local domain list
├── logs/                   # Log files (auto-created)
├── backups/               # Backup files (auto-created)
└── unifi_blocklist.txt    # Generated output
```

## Output Format

The generated `unifi_blocklist.txt` contains:

```sh
# Unifi Cyberprotect Block List
# Generated on: 2025-01-15 10:30:00
# Total domains: 45678
#
ads.example.com
malware.badsite.com
tracker.annoying.net
...
```

## Popular Blocklists

Here are some recommended blocklists to add to your config:

### Ad Blocking

- **EasyList**: `https://easylist.to/easylist/easylist.txt`
- **EasyPrivacy**: `https://easylist.to/easylist/easyprivacy.txt`
- **AdGuard Base**: `https://filters.adtidy.org/extension/chromium/filters/2.txt`

### Security/Malware

- **StevenBlack**: `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts`
- **Malware Domain List**: `https://www.malwaredomainlist.com/hostslist/hosts.txt`
- **URLVoid**: `https://www.urlvoid.com/downloads/hostfiles/`

### Privacy

- **Disconnect**: `https://s3.amazonaws.com/lists.disconnect.me/simple_tracking.txt`
- **OISD**: `https://big.oisd.nl/domainswild`

## ✅ Testing & Verification

These blocklists have been tested with the following tools across **Edge** and **Chrome** browsers:

- [Turtlecute Adblock Test](https://adblock.turtlecute.org/)  
- [Super Adblock Test](https://superadblocktest.com/)  
- [Ad Blocker Test](https://paileactivist.github.io/toolz/adblock.html)  
- [Network Protection Tester](https://itproexpert.com/network-protection-tester/)

## Troubleshooting

### Common Issues

1. **Download failures**: Check internet connectivity and URLs
2. **Empty output**: Verify blocklist URLs are still valid
3. **Too many/few domains**: Adjust whitelist/blacklist settings

### Debug Mode

Run with verbose output to see detailed processing:

```bash
uv run python blocklist_manager.py -v
```

### Log Files

Check the `logs/` directory for detailed execution logs:

```bash
tail -f logs/blocklist_update_*.log
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

MIT License - see LICENSE file for details.

## Support

For issues and questions:

- Check the logs for error details
- Verify your config.yml syntax
- Ensure all URLs are accessible
- Test with a minimal configuration first

#!/usr/bin/env python3
"""
Unifi Cyberprotect Blocklist Manager

This script downloads and processes various blocklist formats and converts them
to Unifi's simple hosts format (one domain per line).
"""

import os
import re
import sys
import time
from datetime import datetime

import requests
import tldextract
import yaml


class BlocklistManager:
    def __init__(self, config_path: str = "config.yml"):
        """Initialize the blocklist manager with configuration."""
        self.config_path = config_path
        self.config = self.load_config()
        self.domains: set[str] = set()

    def load_config(self) -> dict:
        """Load configuration from YAML file."""
        try:
            with open(self.config_path) as f:
                return yaml.safe_load(f) or {}
        except FileNotFoundError:
            print(f"Error: Config file '{self.config_path}' not found.")
            sys.exit(1)
        except yaml.YAMLError as e:
            print(f"Error parsing config file: {e}")
            sys.exit(1)

    def download_list(self, url: str) -> str | None:
        """Download a blocklist from URL with retry logic."""
        download_config = self.config.get("download", {})
        timeout = download_config.get("timeout", 30)
        user_agent = download_config.get("user_agent", "UnifiBlocklistManager/1.0")
        retry_count = download_config.get("retry_count", 3)
        retry_delay = download_config.get("retry_delay", 5)

        headers = {"User-Agent": user_agent}

        for attempt in range(retry_count):
            try:
                print(f"  Downloading (attempt {attempt + 1}/{retry_count})...")
                response = requests.get(url, headers=headers, timeout=timeout)
                response.raise_for_status()
                return response.text
            except requests.RequestException as e:
                print(f"  Download failed: {e}")
                if attempt < retry_count - 1:
                    print(f"  Retrying in {retry_delay} seconds...")
                    time.sleep(retry_delay)
                else:
                    print(f"  Failed to download after {retry_count} attempts")

        return None

    def parse_adblock_format(self, content: str) -> set[str]:
        """Parse AdBlock format lists (like EasyList)."""
        domains = set()

        for line in content.splitlines():
            line = line.strip()

            # Skip comments and empty lines
            if not line or line.startswith("!") or line.startswith("["):
                continue

            # Skip whitelist rules completely
            if line.startswith("@@"):
                continue

            # Skip element hiding rules
            if "##" in line or "#@#" in line:
                continue

            # Handle different AdBlock rule types
            if "||" in line:
                # Domain blocking rules like ||example.com^
                match = re.search(r"\|\|([a-zA-Z0-9.-]+)", line)
                if match:
                    domain = match.group(1)
                    if self.is_valid_domain(domain):
                        domains.add(domain)
            else:
                # Try to extract domain from other formats, but be more careful
                # Only match domains that look like real domains
                domain_match = re.search(r"([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", line)
                if domain_match:
                    domain = domain_match.group(1)
                    if self.is_valid_domain(domain):
                        domains.add(domain)

        return domains

    def parse_hosts_format(self, content: str) -> set[str]:
        """Parse hosts file format (0.0.0.0 domain.com or 127.0.0.1 domain.com)."""
        domains = set()

        for line in content.splitlines():
            line = line.strip()

            # Skip comments and empty lines
            if not line or line.startswith("#"):
                continue

            # Match hosts file format
            parts = line.split()
            if len(parts) >= 2:
                ip = parts[0]
                domain = parts[1]

                # Only process blocking IPs
                if ip in ["0.0.0.0", "127.0.0.1"]:
                    # Validate domain format
                    if self.is_valid_domain(domain):
                        domains.add(domain)

        return domains

    def parse_domains_format(self, content: str) -> set[str]:
        """Parse simple domain list format (one domain per line)."""
        domains = set()

        for line in content.splitlines():
            line = line.strip()

            # Skip comments and empty lines
            if not line or line.startswith("#"):
                continue

            # Remove leading wildcards if present
            if line.startswith("*."):
                line = line[2:]
            elif line.startswith("."):
                line = line[1:]

            # Validate and add domain
            if self.is_valid_domain(line):
                domains.add(line)

        return domains

    def is_valid_domain(self, domain: str) -> bool:
        """Validate domain using tldextract for proper domain recognition."""
        if not domain:
            return False

        # Basic character check - only allow valid domain characters
        if not re.match(r"^[a-zA-Z0-9.-]+$", domain):
            return False

        # Use tldextract to parse the domain
        try:
            parsed = tldextract.extract(domain)

            # Must have both domain and suffix (TLD)
            # parsed.domain is the main domain name (e.g., 'example' from 'example.com')
            # parsed.suffix is the TLD (e.g., 'com' from 'example.com')
            if not parsed.domain or not parsed.suffix:
                return False

            # Must not start or end with dot or hyphen
            if domain.startswith(".") or domain.endswith("."):
                return False
            if domain.startswith("-") or domain.endswith("-"):
                return False

            return True

        except Exception:
            return False

    def process_blocklist(self, blocklist_config: dict) -> set[str]:
        """Process a single blocklist based on its configuration."""
        name = blocklist_config.get("name", "Unknown")
        url = blocklist_config.get("url")
        list_type = blocklist_config.get("type", "domains")
        enabled = blocklist_config.get("enabled", True)

        if not enabled:
            print(f"Skipping disabled list: {name}")
            return set()

        # Validate that URL is provided
        if not url:
            print(f"  Error: No URL provided for list '{name}'")
            return set()

        print(f"Processing: {name}")

        # Get content based on type
        content: str
        if list_type == "local":
            if os.path.exists(url):
                with open(url) as f:
                    content = f.read()
            else:
                print(f"  Warning: Local file '{url}' not found")
                return set()
        else:
            # Download from URL
            downloaded_content = self.download_list(url)
            if downloaded_content is None:
                return set()
            content = downloaded_content

        # Parse based on type
        if list_type == "adblock":
            domains = self.parse_adblock_format(content)
        elif list_type == "hosts":
            domains = self.parse_hosts_format(content)
        elif list_type in ["domains", "local"]:
            domains = self.parse_domains_format(content)
        else:
            print(f"  Warning: Unknown list type '{list_type}'")
            return set()

        print(f"  Extracted {len(domains)} domains")
        return domains

    def apply_whitelist(self, domains: set[str]) -> set[str]:
        """Remove whitelisted domains."""
        processing_config = self.config.get("processing", {})
        whitelist = set(processing_config.get("whitelist", []))

        if whitelist:
            original_count = len(domains)
            domains = domains - whitelist
            removed_count = original_count - len(domains)
            if removed_count > 0:
                print(f"Removed {removed_count} whitelisted domains")

        return domains

    def apply_blacklist(self, domains: set[str]) -> set[str]:
        """Add blacklisted domains."""
        processing_config = self.config.get("processing", {})
        blacklist = set(processing_config.get("blacklist", []))

        if blacklist:
            domains.update(blacklist)
            print(f"Added {len(blacklist)} custom blacklist domains")

        return domains

    def process_all_blocklists(self) -> None:
        """Process all enabled blocklists."""
        print("Starting blocklist processing...")

        for blocklist in self.config.get("blocklists", []):
            domains = self.process_blocklist(blocklist)
            self.domains.update(domains)

        print(f"\nTotal domains collected: {len(self.domains)}")

        # Apply whitelist
        self.domains = self.apply_whitelist(self.domains)

        # Apply blacklist
        self.domains = self.apply_blacklist(self.domains)

        print(f"Final domain count: {len(self.domains)}")

    def generate_output(self) -> None:
        """Generate the Unifi-compatible blocklist file, supporting custom delimiter."""
        output_config = self.config.get("output", {})
        filename = output_config.get("filename", "unifi_blocklist.txt")
        header_template = output_config.get("header", "")
        delimiter = output_config.get("delimiter", "\n")  # Default to newline

        processing_config = self.config.get("processing", {})
        should_sort = processing_config.get("sort", True)

        # Sort domains if requested
        if should_sort:
            domain_list = sorted(self.domains)
        else:
            domain_list = list(self.domains)

        # Write output file
        print(f"\nWriting output to: {filename}")
        with open(filename, "w") as f:
            # Only write header if it's not empty
            if header_template.strip():
                header = header_template.format(
                    timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    count=len(domain_list),
                )
                f.write(header)

            # Write domains using the chosen delimiter
            if domain_list:  # Only write if we have domains
                if delimiter == "\n":
                    # For newline delimiter, write each domain on its own line
                    # This ensures proper line counting for validation
                    for domain in domain_list:
                        f.write(f"{domain}\n")
                else:
                    # For other delimiters, use join and add newline if needed
                    content = delimiter.join(domain_list)
                    if not delimiter.endswith("\n"):
                        content += "\n"
                    f.write(content)

        print(f"Successfully generated blocklist with {len(domain_list)} domains")

    def run(self) -> None:
        """Main execution method."""
        try:
            self.process_all_blocklists()
            self.generate_output()
        except KeyboardInterrupt:
            print("\nOperation cancelled by user")
            sys.exit(1)
        except Exception as e:
            print(f"Error: {e}")
            sys.exit(1)


def main() -> None:
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Unifi Cyberprotect Blocklist Manager")
    parser.add_argument(
        "-c",
        "--config",
        default="config.yml",
        help="Path to configuration file (default: config.yml)",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Enable verbose output"
    )

    args = parser.parse_args()

    manager = BlocklistManager(args.config)
    manager.run()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Update script for Unifi blocklists with scheduling and logging capabilities.
"""

import logging
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path

from blocklist_manager import BlocklistManager


def setup_logging(log_dir: str = "logs") -> logging.Logger:
    """Setup logging configuration."""
    # Create logs directory if it doesn't exist
    Path(log_dir).mkdir(exist_ok=True)

    # Configure logging
    log_filename = (
        f"{log_dir}/blocklist_update_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    )

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[logging.FileHandler(log_filename), logging.StreamHandler(sys.stdout)],
    )

    return logging.getLogger(__name__)


def backup_existing_blocklist(filename: str, backup_dir: str = "backups") -> str | None:
    """Create backup of existing blocklist."""
    if not os.path.exists(filename):
        return None

    # Create backup directory
    Path(backup_dir).mkdir(exist_ok=True)

    # Generate backup filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_filename = f"{backup_dir}/unifi_blocklist_{timestamp}.txt"

    # Copy file
    shutil.copy2(filename, backup_filename)
    return backup_filename


def validate_output(filename: str, min_domains: int = 1000) -> tuple[bool, str]:
    """Validate the generated blocklist file."""
    if not os.path.exists(filename):
        return False, "Output file does not exist"

    try:
        with open(filename) as f:
            lines = f.readlines()

        # Count non-comment lines
        domain_count = sum(
            1 for line in lines if line.strip() and not line.strip().startswith("#")
        )

        if domain_count < min_domains:
            return (
                False,
                f"Too few domains ({domain_count}), expected at least {min_domains}",
            )

        return True, f"Validation passed: {domain_count} domains"

    except Exception as e:
        return False, f"Validation error: {e}"


def update_blocklists(config_path: str = "config.yml", dry_run: bool = False) -> bool:
    """Main update function."""
    logger = setup_logging()

    logger.info("Starting blocklist update process")

    try:
        # Load configuration
        manager = BlocklistManager(config_path)
        output_filename = manager.config.get("output", {}).get(
            "filename", "unifi_blocklist.txt"
        )

        if dry_run:
            logger.info("DRY RUN MODE: No files will be modified")
            output_filename = f"dry_run_{output_filename}"

        # Backup existing file
        if not dry_run:
            backup_file = backup_existing_blocklist(output_filename)
            if backup_file:
                logger.info(f"Created backup: {backup_file}")

        # Process blocklists
        logger.info("Processing blocklists...")
        manager.run()

        # Validate output
        is_valid, message = validate_output(output_filename)
        logger.info(f"Validation result: {message}")

        if not is_valid:
            logger.error("Validation failed!")
            if not dry_run and backup_file:
                logger.info(f"Restoring from backup: {backup_file}")
                shutil.copy2(backup_file, output_filename)
            return False

        logger.info("Blocklist update completed successfully")
        return True

    except Exception as e:
        logger.error(f"Update failed: {e}")
        return False


def main() -> None:
    """Main entry point for update script."""
    import argparse

    parser = argparse.ArgumentParser(description="Update Unifi blocklists")
    parser.add_argument(
        "-c", "--config", default="config.yml", help="Path to configuration file"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run without making changes (dry run mode)",
    )
    parser.add_argument(
        "--cron", action="store_true", help="Run in cron mode (minimal output)"
    )

    args = parser.parse_args()

    # Suppress output in cron mode unless there's an error
    if args.cron:
        logging.getLogger().setLevel(logging.WARNING)

    success = update_blocklists(args.config, args.dry_run)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()

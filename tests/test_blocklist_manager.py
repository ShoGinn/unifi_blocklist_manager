#!/usr/bin/env python3
"""
Test suite for Unifi Cyberprotect Blocklist Manager
"""

import os
import shutil
import sys
import tempfile
from collections.abc import Generator
from typing import Any
from unittest.mock import Mock, mock_open, patch

import pytest
import requests
import yaml

# Add parent directory to path for importing blocklist_manager
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blocklist_manager import BlocklistManager


class TestBlocklistManager:
    """Test cases for BlocklistManager class."""

    @pytest.fixture
    def sample_config(self) -> dict[str, Any]:
        """Sample configuration for testing."""
        return {
            "blocklists": [
                {
                    "name": "Test AdBlock List",
                    "url": "https://example.com/adblock.txt",
                    "type": "adblock",
                    "enabled": True,
                },
                {
                    "name": "Test Hosts List",
                    "url": "https://example.com/hosts.txt",
                    "type": "hosts",
                    "enabled": True,
                },
                {
                    "name": "Test Domain List",
                    "url": "https://example.com/domains.txt",
                    "type": "domains",
                    "enabled": True,
                },
                {
                    "name": "Disabled List",
                    "url": "https://example.com/disabled.txt",
                    "type": "domains",
                    "enabled": False,
                },
            ],
            "processing": {
                "whitelist": ["good-site.com", "trusted.org"],
                "blacklist": ["bad-site.com"],
                "sort": True,
            },
            "output": {
                "filename": "test_output.txt",
                "header": "",  # Empty header for Unifi compatibility
            },
            "download": {"timeout": 10, "retry_count": 2, "retry_delay": 1},
        }

    @pytest.fixture
    def temp_config_file(self, sample_config: dict[str, Any]) -> Generator[str]:
        """Create a temporary config file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
            yaml.dump(sample_config, f)
            temp_path = f.name

        yield temp_path

        # Cleanup
        if os.path.exists(temp_path):
            os.unlink(temp_path)

    @pytest.fixture
    def manager(self, temp_config_file: str) -> BlocklistManager:
        """Create BlocklistManager instance with test config."""
        return BlocklistManager(temp_config_file)

    def test_init(self, temp_config_file: str, sample_config: dict[str, Any]) -> None:
        """Test BlocklistManager initialization."""
        manager = BlocklistManager(temp_config_file)
        assert manager.config_path == temp_config_file
        assert manager.config == sample_config
        assert manager.domains == set()

    def test_load_config_file_not_found(self) -> None:
        """Test loading non-existent config file."""
        with pytest.raises(SystemExit):
            BlocklistManager("non_existent.yml")

    def test_load_config_invalid_yaml(self) -> None:
        """Test loading invalid YAML config."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False) as f:
            f.write("invalid: yaml: content: [")
            temp_path = f.name

        try:
            with pytest.raises(SystemExit):
                BlocklistManager(temp_path)
        finally:
            os.unlink(temp_path)

    def test_is_valid_domain(self, manager: BlocklistManager) -> None:
        """Test domain validation using tldextract."""
        # Valid domains
        assert manager.is_valid_domain("example.com")
        assert manager.is_valid_domain("sub.example.com")
        assert manager.is_valid_domain("test-site.co.uk")
        assert manager.is_valid_domain("site.org")

        # Invalid domains
        assert not manager.is_valid_domain("")
        assert not manager.is_valid_domain("nodot")  # No TLD
        assert not manager.is_valid_domain(".example.com")
        assert not manager.is_valid_domain("example.com.")
        assert not manager.is_valid_domain("-example.com")
        assert not manager.is_valid_domain("example.com-")
        assert not manager.is_valid_domain("exam ple.com")  # Contains space
        assert not manager.is_valid_domain("exam@ple.com")  # Contains @
        # .js is not a valid public suffix
        assert not manager.is_valid_domain("banner.js")
        assert not manager.is_valid_domain("localhost")  # No TLD
        # .local is not a public suffix
        assert not manager.is_valid_domain("test.local")

    def test_parse_adblock_format(self, manager: BlocklistManager) -> None:
        """Test AdBlock format parsing."""
        content = """
        ! This is a comment
        [Adblock Plus 2.0]
        ||ads.example.com^
        ||tracker.bad.com^$third-party
        @@||good-ads.example.com^
        ##.advertisement
        /banner.js
        example.com##div[id="ad"]
        ||malware.site.com^
        """

        domains = manager.parse_adblock_format(content)
        # Now should only extract valid domains from blocking rules, not whitelist
        expected = {"ads.example.com", "tracker.bad.com", "malware.site.com"}
        assert domains == expected

    def test_parse_adblock_format_specific_cases(
        self, manager: BlocklistManager
    ) -> None:
        """Test specific AdBlock format cases."""
        # Test that comments are ignored
        result = manager.parse_adblock_format("! Comment line\n[Adblock Plus]")
        assert result == set()

        # Test basic domain blocking
        result = manager.parse_adblock_format("||example.com^")
        assert result == {"example.com"}

        # Test that element hiding rules are ignored
        result = manager.parse_adblock_format("example.com##.ad")
        assert result == set()

        # Test that whitelist rules are ignored
        result = manager.parse_adblock_format("@@||whitelist.com^")
        assert result == set()

        # Test invalid domains are filtered out
        result = manager.parse_adblock_format("/banner.js\n||valid.com^")
        assert result == {"valid.com"}

    def test_parse_hosts_format(self, manager: BlocklistManager) -> None:
        """Test hosts file format parsing."""
        content = """
        # Comment line
        127.0.0.1 localhost
        0.0.0.0 ads.example.com
        0.0.0.0 tracker.bad.com
        127.0.0.1 malware.site.com
        192.168.1.1 local.router
        """

        domains = manager.parse_hosts_format(content)
        expected = {"ads.example.com", "tracker.bad.com", "malware.site.com"}
        assert domains == expected

    def test_parse_domains_format(self, manager: BlocklistManager) -> None:
        """Test domain list format parsing."""
        content = """
        # Comment line
        ads.example.com
        tracker.bad.com
        *.wildcard.com
        .leading-dot.com

        malware.site.com
        """

        domains = manager.parse_domains_format(content)
        expected = {
            "ads.example.com",
            "tracker.bad.com",
            "wildcard.com",
            "leading-dot.com",
            "malware.site.com",
        }
        assert domains == expected

    @patch("requests.get")
    def test_download_list_success(
        self, mock_get: Mock, manager: BlocklistManager
    ) -> None:
        """Test successful download."""
        mock_response = Mock()
        mock_response.text = "example.com\ntest.com"
        mock_response.raise_for_status.return_value = None
        mock_get.return_value = mock_response

        result = manager.download_list("https://example.com/list.txt")
        assert result == "example.com\ntest.com"

        # Verify request was made with correct headers
        mock_get.assert_called_once()
        call_args = mock_get.call_args
        assert call_args is not None
        assert "User-Agent" in call_args[1]["headers"]

    @patch("requests.get")
    def test_download_list_failure(
        self, mock_get: Mock, manager: BlocklistManager
    ) -> None:
        """Test download failure with retries."""
        mock_get.side_effect = requests.RequestException("Network error")

        result = manager.download_list("https://example.com/list.txt")
        assert result is None

        # Should retry based on config (retry_count = 2)
        assert mock_get.call_count == 2

    @patch("time.sleep")  # Mock sleep to speed up tests
    @patch("requests.get")
    def test_download_list_retry_then_success(
        self, mock_get: Mock, mock_sleep: Mock, manager: BlocklistManager
    ) -> None:
        """Test download retry logic."""
        # First call fails, second succeeds
        mock_response = Mock()
        mock_response.text = "success"
        mock_response.raise_for_status.return_value = None

        mock_get.side_effect = [requests.RequestException("Fail"), mock_response]

        result = manager.download_list("https://example.com/list.txt")
        assert result == "success"
        assert mock_get.call_count == 2
        mock_sleep.assert_called_once_with(1)  # retry_delay from config

    def test_process_blocklist_disabled(self, manager: BlocklistManager) -> None:
        """Test processing disabled blocklist."""
        config = {
            "name": "Test",
            "enabled": False,
            "url": "test.com",
            "type": "domains",
        }
        result = manager.process_blocklist(config)
        assert result == set()

    def test_process_blocklist_no_url(self, manager: BlocklistManager) -> None:
        """Test processing blocklist without URL."""
        config = {"name": "Test", "enabled": True, "type": "domains"}
        result = manager.process_blocklist(config)
        assert result == set()

    @patch("os.path.exists")
    @patch("builtins.open", new_callable=mock_open, read_data="local.com\ntest.com")
    def test_process_blocklist_local_file(
        self, mock_file: Mock, mock_exists: Mock, manager: BlocklistManager
    ) -> None:
        """Test processing local file."""
        mock_exists.return_value = True

        config = {
            "name": "Local Test",
            "url": "test.txt",
            "type": "local",
            "enabled": True,
        }

        result = manager.process_blocklist(config)
        expected = {"local.com", "test.com"}
        assert result == expected

        mock_exists.assert_called_once_with("test.txt")
        mock_file.assert_called_once_with(
            "test.txt"
        )  # No 'r' mode specified in the code

    @patch("os.path.exists")
    def test_process_blocklist_local_file_not_found(
        self, mock_exists: Mock, manager: BlocklistManager
    ) -> None:
        """Test processing non-existent local file."""
        mock_exists.return_value = False

        config = {
            "name": "Missing Local",
            "url": "missing.txt",
            "type": "local",
            "enabled": True,
        }

        result = manager.process_blocklist(config)
        assert result == set()

    @patch.object(BlocklistManager, "download_list")
    def test_process_blocklist_remote_success(
        self, mock_download: Mock, manager: BlocklistManager
    ) -> None:
        """Test processing remote blocklist."""
        mock_download.return_value = "remote.com\nexample.com"

        config = {
            "name": "Remote Test",
            "url": "https://example.com/list.txt",
            "type": "domains",
            "enabled": True,
        }

        result = manager.process_blocklist(config)
        expected = {"remote.com", "example.com"}
        assert result == expected

    @patch.object(BlocklistManager, "download_list")
    def test_process_blocklist_remote_failure(
        self, mock_download: Mock, manager: BlocklistManager
    ) -> None:
        """Test processing remote blocklist download failure."""
        mock_download.return_value = None

        config = {
            "name": "Failed Remote",
            "url": "https://example.com/list.txt",
            "type": "domains",
            "enabled": True,
        }

        result = manager.process_blocklist(config)
        assert result == set()

    def test_apply_whitelist(self, manager: BlocklistManager) -> None:
        """Test whitelist application."""
        domains = {"ads.com", "good-site.com", "tracker.com", "trusted.org"}
        result = manager.apply_whitelist(domains)
        expected = {
            "ads.com",
            "tracker.com",
        }  # whitelist removes good-site.com and trusted.org
        assert result == expected

    def test_apply_blacklist(self, manager: BlocklistManager) -> None:
        """Test blacklist application."""
        domains = {"ads.com", "tracker.com"}
        result = manager.apply_blacklist(domains)
        expected = {
            "ads.com",
            "tracker.com",
            "bad-site.com",
        }  # blacklist adds bad-site.com
        assert result == expected

    @patch.object(BlocklistManager, "process_blocklist")
    def test_process_all_blocklists(
        self, mock_process: Mock, manager: BlocklistManager
    ) -> None:
        """Test processing all blocklists."""
        # Mock the process_blocklist method to return test domains
        mock_process.side_effect = [
            {"ads.com", "tracker.com"},  # First list (enabled)
            {"malware.com", "good-site.com"},  # Second list (enabled)
            {"spam.com"},  # Third list (enabled)
            set(),  # Fourth list (disabled) - this gets called too!
        ]

        manager.process_all_blocklists()

        # Should have processed all 4 blocklists (including disabled one which returns empty set)
        assert mock_process.call_count == 4

        # Final domains should include all domains minus whitelist plus blacklist
        expected_domains = {
            "ads.com",
            "tracker.com",
            "malware.com",
            "spam.com",
            "bad-site.com",
        }
        assert manager.domains == expected_domains

    @patch("builtins.open", new_callable=mock_open)
    def test_generate_output(self, mock_file: Mock, manager: BlocklistManager) -> None:
        """Test output file generation with empty header (Unifi compatible)."""
        manager.domains = {"zebra.com", "apple.com", "beta.com"}

        manager.generate_output()

        # Verify file was opened for writing
        mock_file.assert_called_once_with("test_output.txt", "w")

        # Verify content was written (domains should be sorted)
        handle = mock_file.return_value
        written_calls = handle.write.call_args_list

        # With the new delimiter implementation, all domains are written in one call
        assert len(written_calls) == 3

        # Check the content is properly formatted
        assert "apple.com" in written_calls[0].args[0]
        assert "beta.com" in written_calls[1].args[0]
        assert "zebra.com" in written_calls[2].args[0]

    @patch("builtins.open", new_callable=mock_open)
    def test_generate_output_with_delimiter(
        self, mock_file: Mock, manager: BlocklistManager
    ) -> None:
        """Test output file generation with custom delimiter."""
        # Set custom delimiter
        manager.config["output"]["delimiter"] = ":"
        manager.domains = {"zebra.com", "apple.com", "beta.com"}

        manager.generate_output()

        # Verify file was opened for writing
        mock_file.assert_called_once_with("test_output.txt", "w")

        # Verify content was written
        handle = mock_file.return_value
        written_calls = handle.write.call_args_list

        # Should have only one write call with colon-separated domains plus newline
        assert len(written_calls) == 1

        # Check content is colon-separated and sorted
        content = str(written_calls[0].args[0])
        assert "apple.com:beta.com:zebra.com" in content
        assert content.endswith("\n")

    @patch("builtins.open", new_callable=mock_open)
    def test_generate_output_empty_domains(
        self, mock_file: Mock, manager: BlocklistManager
    ) -> None:
        """Test output generation with no domains."""
        manager.domains = set()

        manager.generate_output()

        # Verify file was opened but no content written (except header if present)
        mock_file.assert_called_once_with("test_output.txt", "w")
        handle = mock_file.return_value
        written_calls = handle.write.call_args_list

        # Should have no writes since no header and no domains
        assert len(written_calls) == 0

    @patch.object(BlocklistManager, "process_all_blocklists")
    @patch.object(BlocklistManager, "generate_output")
    def test_run_success(
        self, mock_generate: Mock, mock_process: Mock, manager: BlocklistManager
    ) -> None:
        """Test successful run."""
        manager.run()

        mock_process.assert_called_once()
        mock_generate.assert_called_once()

    @patch.object(BlocklistManager, "process_all_blocklists")
    def test_run_keyboard_interrupt(
        self, mock_process: Mock, manager: BlocklistManager
    ) -> None:
        """Test run with keyboard interrupt."""
        mock_process.side_effect = KeyboardInterrupt()

        with pytest.raises(SystemExit):
            manager.run()

    @patch.object(BlocklistManager, "process_all_blocklists")
    def test_run_exception(self, mock_process: Mock, manager: BlocklistManager) -> None:
        """Test run with exception."""
        mock_process.side_effect = Exception("Test error")

        with pytest.raises(SystemExit):
            manager.run()


class TestIntegration:
    """Integration tests for complete workflow."""

    @pytest.fixture
    def temp_files(self) -> Generator[dict[str, str]]:
        """Create temporary files for integration testing."""
        files = {}

        # Create temp directory
        temp_dir = tempfile.mkdtemp()

        # Config file
        config_content = {
            "blocklists": [
                {
                    "name": "Test Local",
                    "url": os.path.join(temp_dir, "domains.txt"),
                    "type": "local",
                    "enabled": True,
                }
            ],
            "processing": {
                "whitelist": ["keep.com"],
                "blacklist": ["block.com"],
                "sort": True,
            },
            "output": {"filename": os.path.join(temp_dir, "output.txt")},
        }

        config_path = os.path.join(temp_dir, "config.yml")
        with open(config_path, "w") as f:
            yaml.dump(config_content, f)

        # Domain list file
        domains_path = os.path.join(temp_dir, "domains.txt")
        with open(domains_path, "w") as f:
            f.write("ads.com\nkeep.com\ntracker.com\n")

        files["temp_dir"] = temp_dir
        files["config_path"] = config_path
        files["domains_path"] = domains_path
        files["output_path"] = os.path.join(temp_dir, "output.txt")

        yield files

        # Cleanup
        shutil.rmtree(temp_dir)

    def test_end_to_end_processing(self, temp_files: dict[str, str]) -> None:
        """Test complete end-to-end processing."""
        manager = BlocklistManager(temp_files["config_path"])
        manager.run()

        # Verify output file was created
        assert os.path.exists(temp_files["output_path"])

        # Verify output content
        with open(temp_files["output_path"]) as f:
            content = f.read()

        # Should contain ads.com, tracker.com, block.com (but not keep.com due to whitelist)
        lines = [
            line.strip()
            for line in content.split("\n")
            if line.strip() and not line.startswith("#")
        ]
        expected_domains = sorted(["ads.com", "block.com", "tracker.com"])
        assert lines == expected_domains


if __name__ == "__main__":
    pytest.main([__file__])

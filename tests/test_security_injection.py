from unittest.mock import MagicMock

import pytest

from better_code_review_graph.temporal import TemporalIndex


def test_ensure_temporal_friendly_schema_rejects_malicious_type():
    """Verify that malicious column types are rejected."""
    mock_store = MagicMock()
    mock_conn = mock_store._conn

    # (cid, name, typ, notnull, dflt, pk)
    malicious_type = (0, "col1", "INT; DROP TABLE nodes; --", 0, None, 0)

    mock_conn.execute.side_effect = [
        MagicMock(fetchone=lambda: ("sqlite_autoindex_nodes_1",)),  # legacy check
        MagicMock(fetchall=lambda: [malicious_type]),  # PRAGMA table_info
    ]

    with pytest.raises(RuntimeError, match="Unsafe column type detected"):
        TemporalIndex(mock_store, current_sha="abc")


def test_ensure_temporal_friendly_schema_rejects_malicious_default():
    """Verify that malicious default values are rejected."""
    mock_store = MagicMock()
    mock_conn = mock_store._conn

    # (cid, name, typ, notnull, dflt, pk)
    malicious_default = (0, "col1", "INT", 0, "1); DROP TABLE nodes; --", 0)

    mock_conn.execute.side_effect = [
        MagicMock(fetchone=lambda: ("sqlite_autoindex_nodes_1",)),  # legacy check
        MagicMock(fetchall=lambda: [malicious_default]),  # PRAGMA table_info
    ]

    # Note: currently this might be caught by the blacklist,
    # but we want to ensure it stays caught or is caught by a better regex.
    with pytest.raises(RuntimeError, match="Unsafe default value detected"):
        TemporalIndex(mock_store, current_sha="abc")


def test_ensure_temporal_friendly_schema_rejects_malicious_name():
    """Verify that malicious column names are rejected."""
    mock_store = MagicMock()
    mock_conn = mock_store._conn

    # (cid, name, typ, notnull, dflt, pk)
    malicious_name = (0, 'col1" --', "INT", 0, None, 0)

    mock_conn.execute.side_effect = [
        MagicMock(fetchone=lambda: ("sqlite_autoindex_nodes_1",)),  # legacy check
        MagicMock(fetchall=lambda: [malicious_name]),  # PRAGMA table_info
    ]

    with pytest.raises(RuntimeError, match="Unsafe column name detected"):
        TemporalIndex(mock_store, current_sha="abc")


def test_ensure_temporal_friendly_schema_rejects_sneaky_injection_default():
    """Verify that sneaky default values that bypass the blacklist are rejected."""
    mock_store = MagicMock()
    mock_conn = mock_store._conn

    # This payload does NOT contain ; -- or /*
    # But it adds a new column 'secret' to the table.
    malicious_default = (0, "col1", "INT", 0, "1, secret TEXT", 0)

    mock_conn.execute.side_effect = [
        MagicMock(fetchone=lambda: ("sqlite_autoindex_nodes_1",)),  # legacy check
        MagicMock(fetchall=lambda: [malicious_default]),  # PRAGMA table_info
    ]

    # If the current logic is weak, this will NOT raise RuntimeError here,
    # but it will result in a vulnerable CREATE TABLE statement later.
    # We want our FIX to make this raise RuntimeError.
    with pytest.raises(RuntimeError, match="Unsafe default value detected"):
        TemporalIndex(mock_store, current_sha="abc")


def test_get_git_content_uses_end_of_options():
    """Verify that _get_git_content includes --end-of-options to prevent argument injection."""
    from pathlib import Path
    from unittest.mock import patch

    from better_code_review_graph.tools import _get_git_content

    with patch("subprocess.run") as mock_run:
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = b"mock content"
        _get_git_content(Path("/tmp"), "HEAD", "some/file.py")

        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]

        assert "--end-of-options" in args, "Must use --end-of-options to prevent git argument injection"

        # Verify the order: --end-of-options must come before the dynamic argument
        end_idx = args.index("--end-of-options")
        assert args[-1] == "HEAD:some/file.py"
        assert end_idx < len(args) - 1


def test_get_changed_files_uses_end_of_options():
    """Verify that get_changed_files includes --end-of-options to prevent argument injection."""
    from pathlib import Path
    from unittest.mock import patch

    from better_code_review_graph.incremental import get_changed_files

    with patch("subprocess.run") as mock_run:
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "some/file.py\n"
        get_changed_files(Path("/tmp"), "HEAD~1")

        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]

        assert "--end-of-options" in args, "Must use --end-of-options to prevent git argument injection"

        # Verify the order: --end-of-options must come before the dynamic argument
        end_idx = args.index("--end-of-options")
        assert args[-1] == "HEAD~1"
        assert end_idx < len(args) - 1

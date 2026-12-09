import re
from pathlib import Path

import pytest


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
VAGRANTFILES = (
    REPOSITORY_ROOT / "infrastructure" / "Vagrantfile",
    REPOSITORY_ROOT
    / "infrastructure"
    / "multi-machine"
    / "Vagrantfile",
)
ENV_PATHS = (
    REPOSITORY_ROOT / ".env",
    REPOSITORY_ROOT / "backend" / ".env",
)
SYNCED_FOLDER_PATTERN = re.compile(
    r"""(?m)^\s*(?:(?:target|config)\.)?vm\.synced_folder\s+"""
    r"""(['"])(.*?)\1,\s*"""
    r"""(['"])(.*?)\3,\s*(.*?)\s*$"""
)


def _is_within(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


@pytest.mark.parametrize("vagrantfile", VAGRANTFILES)
def test_vagrantfiles_do_not_share_repository_or_env_directories(vagrantfile):
    text = vagrantfile.read_text(encoding="utf-8")
    folder_calls = list(SYNCED_FOLDER_PATTERN.finditer(text))

    assert text.count(".synced_folder") == len(folder_calls)
    assert len(folder_calls) == 1

    for call in folder_calls:
        source = Path(call.group(2))
        if not source.is_absolute():
            source = (vagrantfile.parent / source).resolve()
        options = call.group(5)
        is_disabled = re.search(r"\bdisabled\s*:\s*true\b", options) is not None

        if not is_disabled:
            assert source != REPOSITORY_ROOT
            assert REPOSITORY_ROOT not in source.parents
            assert not any(_is_within(env_path, source) for env_path in ENV_PATHS)

        assert is_disabled
        assert call.group(4) == "/vagrant"

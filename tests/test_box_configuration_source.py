import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BOX_CONFIGURATION = ROOT / "infrastructure" / "box.json"
TEXT_SUFFIXES = {
    ".json",
    ".md",
    ".ps1",
    ".psm1",
    ".py",
    ".rb",
    ".sh",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
}
IGNORED_DIRECTORIES = {
    ".git",
    ".pytest_cache",
    ".venv",
    "__pycache__",
    "node_modules",
}


def test_box_name_and_version_are_defined_only_in_shared_json():
    box_configuration = json.loads(
        BOX_CONFIGURATION.read_text(encoding="utf-8")
    )
    for field in ("name", "version"):
        value = box_configuration[field]
        assert isinstance(value, str) and value

        duplicates = []
        for path in ROOT.rglob("*"):
            if (
                not path.is_file()
                or path == BOX_CONFIGURATION
                or path.suffix.lower() not in TEXT_SUFFIXES
                or IGNORED_DIRECTORIES.intersection(path.relative_to(ROOT).parts)
            ):
                continue
            try:
                contents = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if value in contents:
                duplicates.append(path.relative_to(ROOT).as_posix())

        assert duplicates == [], (
            f"Box {field} is duplicated outside infrastructure/box.json: "
            f"{duplicates}"
        )

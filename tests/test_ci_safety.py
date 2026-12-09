import subprocess

import pytest


@pytest.mark.parametrize(
    "executable",
    ["vagrant", "VBoxManage", r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"],
)
def test_test_harness_blocks_live_lab_commands(executable):
    with pytest.raises(RuntimeError, match="disabled during tests"):
        subprocess.run([executable, "status"], check=False)

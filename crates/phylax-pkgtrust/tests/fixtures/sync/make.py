"""Rebuilds the sync databases here. Needs `pip install zstandard`. Inert, made-up packages."""

import gzip
import io
import pathlib
import tarfile

import zstandard

HERE = pathlib.Path(__file__).parent
SYNC = HERE / "var/lib/pacman/sync"
# A name long enough to force a pax `path` record, as bsdtar writes for long names.
LONG = "a-very-long-package-name-" + "x" * 90


def archive(packages):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, version in packages:
            directory = tarfile.TarInfo(f"{name}-{version}")
            directory.type = tarfile.DIRTYPE
            tar.addfile(directory)
            body = f"%NAME%\n{name}\n\n%VERSION%\n{version}\n\n".encode()
            desc = tarfile.TarInfo(f"{name}-{version}/desc")
            desc.size = len(body)
            tar.addfile(desc, io.BytesIO(body))
    return out.getvalue()


SYNC.mkdir(parents=True, exist_ok=True)
core = archive([("bash", "5.3.3-1"), ("filesystem", "2025.10.12-1"), (LONG, "1-1")])
(SYNC / "core.db").write_bytes(gzip.compress(core, mtime=0))
v3 = archive([("linux-cachyos", "6.18.1-2"), ("bash", "5.3.3-1.1"), ("gtk3", "1:3.24.51-1")])
(SYNC / "cachyos-v3.db").write_bytes(zstandard.ZstdCompressor(level=19).compress(v3))
# A repository that is no longer in pacman.conf.
gone = archive([("removed-repo-tool", "1.0-1")])
(SYNC / "old-repo.db").write_bytes(gzip.compress(gone, mtime=0))
# Cut in the middle of the compressed stream.
whole = gzip.compress(archive([("first", "1-1"), ("second", "2-1")] * 40), mtime=0)
(HERE / "truncated.db").write_bytes(whole[: len(whole) // 2])

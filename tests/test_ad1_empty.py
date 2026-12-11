from __future__ import annotations

import zlib
from io import BytesIO
from typing import TYPE_CHECKING

import pytest
from dissect.cstruct import dumps

from dissect.evidence.ad1.ad1 import AD1, EntryType
from dissect.evidence.ad1.c_ad1 import c_ad1

if TYPE_CHECKING:
    from typing import BinaryIO


def synthetic_ad1(data: bytes, entry_type: EntryType) -> BytesIO:
    """Build a single-file logical image with ordinary synthetic contents."""
    compressed = zlib.compress(data) if data else b""
    metadata_offset = 0x210 + len(compressed) if data else 0x200
    size = str(len(data)).encode()
    logical = BytesIO()
    logical.write(
        dumps(
            c_ad1.LogicalImageHeader(
                magic=b"ADLOGICALIMAGE",
                version=4,
                chunk_size=0x10000,
                first_file_offset=0x100,
                name_len=6,
                name=b"sample",
            )
        )
    )
    logical.seek(0x100)
    logical.write(
        dumps(
            c_ad1.FileEntry(
                meta=metadata_offset,
                zlib_meta=0x200 if data else 0,
                size=len(data),
                type=entry_type,
                name_len=11,
                name=b"example.txt",
            )
        )
    )
    if data:
        logical.seek(0x200)
        logical.write(dumps(c_ad1.FileEntryChunks(num_chunks=1, chunks=[0x210])))
        logical.write(compressed)
    logical.seek(metadata_offset)
    logical.write(dumps(c_ad1.FileMeta(type=c_ad1.MetaType.FileSize, len=len(size), data=size)))
    segment = c_ad1.SegmentedFileHeader(
        magic=b"ADSEGMENTEDFILE",
        segment_number=1,
        segment_count=1,
        segment_size=512 + len(logical.getvalue()),
        logical_image_offset=512,
    )
    return BytesIO(dumps(segment) + logical.getvalue())


@pytest.mark.parametrize("entry_type", [EntryType.File, EntryType.Unknown_File])
@pytest.mark.parametrize("data", [b"", b"ordinary file contents"])
def test_ad1_file_contents(data: bytes, entry_type: EntryType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Read empty files without a chunk table and preserve ordinary file reads."""
    image = synthetic_ad1(data, entry_type)
    chunk_parser = c_ad1.FileEntryChunks

    def parse_chunks(stream: BinaryIO) -> c_ad1.FileEntryChunks:
        # Offset zero contains the logical image header, not a chunk table.
        # Check before parsing so a regression never interprets it as a count.
        assert stream.tell() != 0, "An empty AD1 file has no chunk table"
        return chunk_parser(stream)

    monkeypatch.setattr(c_ad1, "FileEntryChunks", parse_chunks)
    with AD1(image) as fs:
        entry = fs.entry("sample/example.txt")
        assert entry.is_file()
        assert entry.size == len(data)
        with entry.open() as stream:
            assert stream.read() == data
            assert stream.tell() == len(data)
            assert stream.read(1) == b""
            assert stream.seek(0) == 0
            assert stream.read(0) == b""
            assert stream.read(7) == data[:7]
            assert stream.read() == data[7:]


def test_ad1_empty_directory() -> None:
    """An empty directory must still reject file reads."""
    with AD1(synthetic_ad1(b"", EntryType.Directory)) as fs, pytest.raises(IsADirectoryError, match=r"example\.txt"):
        fs.open("sample/example.txt")

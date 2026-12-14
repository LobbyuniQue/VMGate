"""Read back a built MSI as a database. Never opens an installer session."""
from contextlib import contextmanager
import ctypes
import hashlib
from pathlib import PurePosixPath
import re
import uuid


# Keep this family and the component IDs compatible with the v1.3.1 installer.
FAMILY = uuid.UUID("5f2d1649-e5a0-4b41-8a95-a88ce0319eac")


def product(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("The stable MSI requires a numeric major.minor.patch version.")
    return "{" + str(uuid.uuid5(FAMILY, "stable/" + version)).upper() + "}"


def identifier(prefix, relative):
    return prefix + hashlib.sha256(relative.casefold().encode()).hexdigest()[:30]


def expected_files(sizes):
    rows = set()
    for path, size in sizes.items():
        rel = PurePosixPath(path)
        folder = "AppFolder" if rel.parent == PurePosixPath() else identifier("D", rel.parent.as_posix())
        rows.add((identifier("F", path), identifier("C", path), folder, rel.name, str(size)))
    return rows


def check_tables(version, sizes, properties, files):
    for name, value in {"ProductVersion":version, "ProductCode":product(version),
                        "UpgradeCode":"{" + str(FAMILY).upper() + "}"}.items():
        if properties.get(name) != value:
            raise ValueError(f"Unexpected MSI {name}.")
    actual = {(file, component, folder, name.split("|")[-1], size)
              for file, component, folder, name, size in files}
    if len(files) != len(sizes) or actual != expected_files(sizes):
        raise ValueError("MSI files or destination components differ from the verified Windows payload.")


def verify_msi(path, version, sizes):
    """Check the MSI database in read-only mode without executing the package."""
    if not hasattr(ctypes, "WinDLL"):
        raise ValueError("Verify Windows MSI packages on Windows.")
    msi = ctypes.WinDLL("msi.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    handle = ctypes.c_uint

    def require(code):
        if code:
            raise ValueError(f"Cannot read MSI release metadata (Windows error {code}).")

    @contextmanager
    def opened(operation, *args):
        item = handle()
        require(operation(*args, ctypes.byref(item)))
        try:
            yield item
        finally:
            msi.MsiCloseHandle(item)

    def query(sql, fields):
        result = []
        with opened(msi.MsiDatabaseOpenViewW, db, sql) as view:
            require(msi.MsiViewExecute(view, 0))
            try:
                record = handle()
                while True:
                    code = msi.MsiViewFetch(view, ctypes.byref(record))
                    if code == 259:  # ERROR_NO_MORE_ITEMS
                        return result
                    require(code)
                    try:
                        row = []
                        for index in range(1, fields + 1):
                            value = ctypes.create_unicode_buffer(1024)
                            length = ctypes.c_uint(len(value))
                            require(msi.MsiRecordGetStringW(record, index, value, ctypes.byref(length)))
                            row.append(value.value)
                        result.append(tuple(row))
                    finally:
                        msi.MsiCloseHandle(record)
            finally:
                msi.MsiViewClose(view)

    with opened(msi.MsiOpenDatabaseW, str(path.resolve()), None) as db:  # MSIDBOPEN_READONLY
        properties = dict(query("SELECT `Property`, `Value` FROM `Property`", 2))
        files = query("SELECT `File`.`File`, `File`.`Component_`, `Component`.`Directory_`, "
                      "`File`.`FileName`, `File`.`FileSize` FROM `File`, `Component` "
                      "WHERE `File`.`Component_` = `Component`.`Component`", 5)
    check_tables(version, sizes, properties, files)

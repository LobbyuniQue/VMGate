"""Read back a built MSI as a database. Never opens an installer session."""
from contextlib import contextmanager
import ctypes
import hashlib
from pathlib import Path, PurePosixPath
import re
import tempfile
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


def check_policy(properties, actions, records, dialogs):
    if actions:
        raise ValueError("Unexpected custom action in the Windows Installer payload.")
    if (properties.get("MSIRESTARTMANAGERCONTROL") != "DisableShutdown"
            or properties.get("REBOOT") != "ReallySuppress"
            or properties.get("ARPSYSTEMCOMPONENT")
            or properties.get("ARPNOREMOVE")
            or not {"FilesInUse", "MsiRMFilesInUse"}.issubset(dialogs)):
        raise ValueError("Missing system file-in-use handling or uninstall entry.")
    key = r"Software\VMGate\Desktop"
    if len(records) != 2 or set(records) != {
            ("2", key, "InstallDir", "[AppFolder]", "InstallRecord"),
            ("2", key, "Version", properties["ProductVersion"], "InstallRecord")}:
        raise ValueError("Unexpected installer registry entries.")


def check_windows_ui(properties, fonts, prompts, upgrades):
    """Settings can show the system UI without ever starting the EXE."""
    if (properties.get("ProductLanguage") != "0"
            or not fonts or any(face != "MS Shell Dlg" for face in fonts)):
        raise ValueError("Windows Installer must use language-neutral system dialogs.")
    # The two WiX fallback prompts must also work without optional font packs.
    for dialog in ("FilesInUse", "MsiRMFilesInUse"):
        text = [value for name, value in prompts if name == dialog and value.strip()]
        if not text or any(not value.isascii() for value in text):
            raise ValueError(f"Missing or unreadable {dialog} fallback controls.")
    code, version = "{" + str(FAMILY).upper() + "}", properties["ProductVersion"]
    # A language filter would silently exclude the old zh-CN installation.
    if len(upgrades) != 2 or set(upgrades) != {
            (code, "", version, "", "1", "WIX_UPGRADE_DETECTED"),
            (code, version, "", "", "2", "WIX_DOWNGRADE_DETECTED")}:
        raise ValueError("Unexpected Windows Installer upgrade or downgrade scope.")


def check_directories(payload, properties, directories):
    if properties.get("ALLUSERS") != "1":
        raise ValueError("Expected a per-machine Windows installer.")
    # Component directory IDs alone do not establish where Windows writes the files.
    actual = {key:(parent, name.split(":", 1)[0].split("|")[-1]) for key, parent, name in directories}
    expected = {"AppFolder":("ProgramFiles64Folder", "VMGate")}
    for name in payload:
        parent, relative = "AppFolder", PurePosixPath()
        for part in PurePosixPath(name).parts[:-1]:
            relative /= part
            child = identifier("D", relative.as_posix())
            expected[child] = (parent, part)
            parent = child
    if any(actual.get(key) != value for key, value in expected.items()):
        raise ValueError("MSI installation directories differ from the verified layout.")


def check_cabinet(cabinet, expected):
    """Read verified file IDs into private, generated paths. Never trust CAB paths."""
    class CabinetFile(ctypes.Structure):
        _fields_ = [("name", ctypes.c_wchar_p), ("size", ctypes.c_uint), ("error", ctypes.c_uint),
                    ("dos_date", ctypes.c_ushort), ("dos_time", ctypes.c_ushort),
                    ("dos_attributes", ctypes.c_ushort), ("target", ctypes.c_wchar * 260)]

    setup = ctypes.WinDLL("setupapi.dll", winmode=0x800, use_last_error=True)
    callback = ctypes.WINFUNCTYPE(ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint,
                                  ctypes.c_void_p, ctypes.c_void_p)
    paths = {}
    errors = []

    @callback
    def select_file(context, event, data, extra):
        try:
            if event == 0x12:  # SPFILENOTIFY_NEEDNEWCABINET
                errors.append("External MSI cabinets are not permitted.")
                return 13  # ERROR_INVALID_DATA
            if event != 0x11:  # SPFILENOTIFY_FILEINCABINET
                return 0
            info = CabinetFile.from_address(data)
            name = info.name
            if name not in expected or name in paths or info.size != len(expected[name]):
                raise ValueError("Unexpected file, size or duplicate in MSI cabinet.")
            target = cabinet.parent / str(len(paths))
            if len(str(target)) >= 260:
                raise ValueError("Use a shorter temporary path for MSI verification.")
            info.target = str(target)
            paths[name] = target
            return 1  # FILEOP_DOIT
        except Exception as exc:
            errors.append(str(exc))
            return 0  # FILEOP_ABORT

    ok = setup.SetupIterateCabinetW(str(cabinet), 0, select_file, None)
    if errors:
        raise ValueError(errors[0])
    if not ok or paths.keys() != expected.keys():
        raise ValueError("Incomplete or unreadable embedded MSI cabinet.")
    for name, target in paths.items():
        if not target.is_file() or target.read_bytes() != expected[name]:
            raise ValueError("Embedded MSI file differs from the verified Windows payload.")


def verify_msi(path, version, payload):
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

    def export_cabinet(name, target):
        # Only the generated internal cabinet is supported. No external media or names.
        if not re.fullmatch(r"#[a-zA-Z0-9_-]+\.cab", name):
            raise ValueError("Expected one embedded MSI cabinet.")
        sql = f"SELECT `Data` FROM `_Streams` WHERE `Name`='{name[1:]}'"
        with opened(msi.MsiDatabaseOpenViewW, db, sql) as view:
            require(msi.MsiViewExecute(view, 0))
            with opened(msi.MsiViewFetch, view) as record, target.open("xb") as stream:
                remaining = msi.MsiRecordDataSize(record, 1)
                if not 0 < remaining <= sum(sizes.values()) + 1048576:
                    raise ValueError("Unexpected embedded MSI cabinet size.")
                chunk = ctypes.create_string_buffer(65536)
                while remaining:
                    count = ctypes.c_uint(min(len(chunk), remaining))
                    require(msi.MsiRecordReadStream(record, 1, chunk, ctypes.byref(count)))
                    if not count.value:
                        raise ValueError("Truncated embedded MSI cabinet.")
                    stream.write(chunk.raw[:count.value])
                    remaining -= count.value

    sizes = {name:len(data) for name, data in payload.items()}
    with opened(msi.MsiOpenDatabaseW, str(path.resolve()), None) as db:  # MSIDBOPEN_READONLY
        properties = dict(query("SELECT `Property`, `Value` FROM `Property`", 2))
        tables = {row[0] for row in query("SELECT `Name` FROM `_Tables`", 1)}
        actions = query("SELECT `Action` FROM `CustomAction`", 1) if "CustomAction" in tables else []
        records = query("SELECT `Root`, `Key`, `Name`, `Value`, `Component_` FROM `Registry`", 5)
        dialogs = {row[0] for row in query("SELECT `Dialog` FROM `Dialog`", 1)}
        check_policy(properties, actions, records, dialogs)
        fonts = [face for face, in query("SELECT `FaceName` FROM `TextStyle`", 1)]
        prompts = query("SELECT `Dialog_`, `Text` FROM `Control` "
                        "WHERE `Dialog_`='FilesInUse' OR `Dialog_`='MsiRMFilesInUse'", 2)
        upgrades = query("SELECT `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, "
                         "`Attributes`, `ActionProperty` FROM `Upgrade`", 6)
        check_windows_ui(properties, fonts, prompts, upgrades)
        files = query("SELECT `File`.`File`, `File`.`Component_`, `Component`.`Directory_`, "
                      "`File`.`FileName`, `File`.`FileSize` FROM `File`, `Component` "
                      "WHERE `File`.`Component_` = `Component`.`Component`", 5)
        check_tables(version, sizes, properties, files)
        directories = query("SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`", 3)
        check_directories(payload, properties, directories)
        media = query("SELECT `Cabinet` FROM `Media`", 1)
        if len(media) != 1:
            raise ValueError("Expected one embedded MSI cabinet.")
        with tempfile.TemporaryDirectory(prefix="vmg-") as tmp:
            cabinet = Path(tmp) / "payload.cab"
            export_cabinet(media[0][0], cabinet)
            check_cabinet(cabinet, {identifier("F", name):data for name, data in payload.items()})

#include "collector.hpp"

#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <cwctype>

#pragma comment(lib, "vssapi.lib")

namespace {

struct Snapshot {
    std::wstring volume;
    std::wstring device;
    VSS_ID id{};
    IVssBackupComponents* backup = nullptr;
    bool completed = false;

    ~Snapshot() {
        if (!backup) return;
        if (!completed) backup->AbortBackup();
        backup->Release();
    }
};

std::map<std::wstring, std::unique_ptr<Snapshot>> snapshots;
bool com_ready = false;
bool com_owned = false;
bool admin_checked = false;
bool admin_allowed = false;

std::wstring upper_key(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(), [](wchar_t c) {
        return (wchar_t)towupper(c);
    });
    return value;
}

std::string hres(HRESULT hr) {
    std::ostringstream os;
    os << std::hex << (uint32_t)hr;
    return os.str();
}

HRESULT ensure_com() {
    if (com_ready) return S_OK;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) {
        com_ready = true;
        com_owned = true;
        return S_OK;
    }
    if (hr == RPC_E_CHANGED_MODE) {
        com_ready = true;
        com_owned = false;
        return S_OK;
    }
    return hr;
}

bool wait_async(IVssAsync* async, HRESULT& status) {
    if (!async) return false;
    HRESULT hr = async->Wait();
    if (FAILED(hr)) { status = hr; return false; }
    hr = async->QueryStatus(&status, nullptr);
    if (FAILED(hr)) { status = hr; return false; }
    return SUCCEEDED(status);
}

bool volume_for(const fs::path& path, std::wstring& volume) {
    std::error_code ec;
    fs::path full = fs::absolute(path, ec);
    wchar_t buf[MAX_PATH + 1]{};
    if (!GetVolumePathNameW(full.c_str(), buf, MAX_PATH)) return false;
    volume = buf;
    return !volume.empty();
}

bool create_snapshot(const std::wstring& volume) {
    std::wstring key = upper_key(volume);
    if (snapshots.count(key)) return true;
    if (!admin_checked) {
        admin_allowed = is_admin();
        admin_checked = true;
        if (!admin_allowed) logmsg("vss: admin required, skipped");
    }
    if (!admin_allowed) return false;
    HRESULT hr = ensure_com();
    if (FAILED(hr)) {
        logmsg("vss: CoInitializeEx failed " + hres(hr));
        return false;
    }

    IVssBackupComponents* raw = nullptr;
    hr = CreateVssBackupComponents(&raw);
    if (FAILED(hr) || !raw) {
        logmsg("vss: CreateVssBackupComponents failed " + hres(hr));
        return false;
    }

    auto snap = std::make_unique<Snapshot>();
    snap->volume = volume;
    snap->backup = raw;

    hr = raw->InitializeForBackup();
    if (FAILED(hr)) {
        logmsg("vss: InitializeForBackup failed " + hres(hr));
        return false;
    }
    hr = raw->SetBackupState(true, false, VSS_BT_FULL, false);
    if (FAILED(hr)) {
        logmsg("vss: SetBackupState failed " + hres(hr));
        return false;
    }

    IVssAsync* async = nullptr;
    hr = raw->GatherWriterMetadata(&async);
    if (SUCCEEDED(hr) && async) {
        HRESULT status = S_OK;
        if (!wait_async(async, status)) logmsg("vss: GatherWriterMetadata status " + hres(status));
        async->Release();
        async = nullptr;
    } else {
        logmsg("vss: GatherWriterMetadata call failed " + hres(hr));
    }

    VSS_ID set_id{};
    hr = raw->StartSnapshotSet(&set_id);
    if (FAILED(hr)) {
        logmsg("vss: StartSnapshotSet failed " + hres(hr));
        return false;
    }

    VSS_ID snapshot_id{};
    hr = raw->AddToSnapshotSet(const_cast<wchar_t*>(volume.c_str()), GUID_NULL, &snapshot_id);
    if (FAILED(hr)) {
        logmsg("vss: AddToSnapshotSet failed " + hres(hr));
        return false;
    }

    hr = raw->PrepareForBackup(&async);
    if (FAILED(hr) || !async) {
        logmsg("vss: PrepareForBackup call failed " + hres(hr));
        return false;
    }
    HRESULT status = S_OK;
    bool ok = wait_async(async, status);
    async->Release();
    async = nullptr;
    if (!ok) {
        logmsg("vss: PrepareForBackup status " + hres(status));
        return false;
    }

    hr = raw->DoSnapshotSet(&async);
    if (FAILED(hr) || !async) {
        logmsg("vss: DoSnapshotSet call failed " + hres(hr));
        return false;
    }
    ok = wait_async(async, status);
    async->Release();
    async = nullptr;
    if (!ok) {
        logmsg("vss: DoSnapshotSet status " + hres(status));
        return false;
    }

    VSS_SNAPSHOT_PROP props{};
    hr = raw->GetSnapshotProperties(snapshot_id, &props);
    if (FAILED(hr) || !props.m_pwszSnapshotDeviceObject) {
        logmsg("vss: GetSnapshotProperties failed " + hres(hr));
        return false;
    }
    snap->device = props.m_pwszSnapshotDeviceObject;
    VssFreeSnapshotProperties(&props);
    snap->id = snapshot_id;

    hr = raw->BackupComplete(&async);
    if (SUCCEEDED(hr) && async) {
        status = S_OK;
        if (!wait_async(async, status)) logmsg("vss: BackupComplete status " + hres(status));
        async->Release();
        async = nullptr;
    } else {
        logmsg("vss: BackupComplete call failed " + hres(hr));
    }
    snap->completed = true;

    while (!snap->device.empty() && snap->device.back() == L'\\') snap->device.pop_back();
    logmsg("vss: snapshot " + wstr_to_utf8(snap->device));
    snapshots[key] = std::move(snap);
    return true;
}

} // namespace

bool vss_prepare_all() {
    if (!is_admin()) {
        logmsg("vss: admin required, watchdog fallback");
        return false;
    }
    int made = 0;
    std::unordered_set<std::wstring> seen;
    for (const auto& root : {LOCAL, ROAM}) {
        std::error_code ec;
        if (root.empty() || !fs::exists(root, ec)) continue;
        std::wstring volume;
        if (!volume_for(root, volume)) continue;
        std::wstring key = upper_key(volume);
        if (!seen.insert(key).second) continue;
        if (create_snapshot(volume)) ++made;
    }
    logmsg("vss: prepared " + std::to_string(made) + " snapshot(s)");
    return made > 0;
}

std::optional<fs::path> vss_map_path(const fs::path& live) {
    std::error_code ec;
    if (!fs::exists(live, ec)) return std::nullopt;
    std::wstring volume;
    if (!volume_for(live, volume)) return std::nullopt;
    std::wstring key = upper_key(volume);
    if (!snapshots.count(key) && !create_snapshot(volume)) return std::nullopt;

    Snapshot* snap = snapshots[key].get();
    fs::path full = fs::absolute(live, ec);
    std::wstring full_w = full.wstring();
    std::wstring rel = full_w.substr(volume.size());
    while (!rel.empty() && rel.front() == L'\\') rel.erase(rel.begin());
    std::wstring mapped = snap->device;
    if (!rel.empty()) mapped += L"\\" + rel;
    return fs::path(mapped);
}

void vss_cleanup() {
    for (auto& [key, snap] : snapshots) {
        (void)key;
        if (!snap || !snap->backup || !snap->completed) continue;
        LONG deleted = 0;
        VSS_ID non_deleted{};
        HRESULT hr = snap->backup->DeleteSnapshots(snap->id, VSS_OBJECT_SNAPSHOT, true, &deleted, &non_deleted);
        if (FAILED(hr)) logmsg("vss: DeleteSnapshots failed " + hres(hr));
        else logmsg("vss: deleted " + std::to_string(deleted) + " snapshot(s)");
    }
    snapshots.clear();
    if (com_ready && com_owned) CoUninitialize();
    com_ready = false;
    com_owned = false;
}

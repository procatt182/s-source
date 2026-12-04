#pragma once
#include "../common/rbh_common.h"

// Guardian module — RuntimeBrokerHost.exe.
// Single-instance mutex, session guard, LoadLibraryW of the payload DLL,
// HostStart export call, heartbeat + watchdog. Clean PE, no BINDBIND marker.

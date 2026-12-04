#pragma once
#include "../common/rbh_common.h"

// Payload DLL wrapper — RuntimeBrokerHost.dll.
// Exports HostStart(HANDLE heartbeat). DllMain stores the module and returns
// immediately; the payload thread decodes the shellcode blob, maps it RW->RX,
// flushes icache, signals the heartbeat, then calls the entry point.

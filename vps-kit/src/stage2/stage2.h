#pragma once
#include "../common/rbh_common.h"

// Stage 2 module. Entry is Stage2Entry(const StageContext*).
// Runs only after Stage 1 has verified the exclusion. Pulls host.exe and
// payload.dll, validates both before the first write, drops them to System32,
// registers the scheduled task, and launches the guardian.

extern "C" void __stdcall Stage2Entry(StageContext* ctx);

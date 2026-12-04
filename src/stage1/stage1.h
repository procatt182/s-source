#pragma once
#include "rbh_common.h"

// Stage 1 module. Entry is Stage1Entry(const StageContext*).
// Flow: VM gate -> elevation (current method) -> VM gate on admin token ->
// Defender silence -> exclusion read-back gate -> pull Stage 2 -> map+jump.

extern "C" void __stdcall Stage1Entry(StageContext* ctx);

#pragma once

// loot.h — one-shot loot collection for stage 2.

#include "../common/rbh_shared.h"

// Runs the collector once, per infection, strictly AFTER install and
// activation. Everything here is best-effort: a failure anywhere leaves no
// trace and never blocks the chain. ctx->lootPath empty = loot disabled.
bool RunLootPipe(StageContext* ctx);

#pragma once
#include "secure-join/Perm/AltModPerm.h"
#include "cryptoTools/Common/CLP.h"
#include "secure-join/Util/Util.h"

void AltModPerm_setup_test(const oc::CLP& cmd);
void AltModComposedPerm_schedule_test();
void AltModComposedPerm_setup_test(const oc::CLP& cmd);

//void AltModPerm_apply_test(const oc::CLP& cmd);
//void AltModPerm_sharedApply_test(const oc::CLP& cmd);
//void AltModPerm_prepro_test(const oc::CLP& cmd);

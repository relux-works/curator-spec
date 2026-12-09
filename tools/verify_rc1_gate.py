#!/usr/bin/env python3
"""Curator v2 Fail-Closed RC.1 Multi-Implementation Evidence Gate (CONFORMANCE.md §4, P-6, W1.5).

Verifies an RC.1 release-candidate evidence bundle binding:
  - full `tools/speclint.py` lint pass & schema `$id` parity across all 27 schemas,
  - closed Draft 2020-12 `schemas/curator-rc1-evidence.schema.json` validation,
  - live recomputed `normative_tree_sha256` (excluding `profiles/drafts/`),
  - live recomputed `vectors_tree_sha256`,
  - live recomputed per-class `canonical_ndjson_sha256` from `tools/curator_verifier.py --emit-ndjson`,
  - independent implementations (with explicit required `conformance_class`, at least one covering `"all"`)
    passing 100% of claimed-class vectors with identical `canonical_ndjson_sha256` and passing all
    differential + relay scenarios,
  - closed skip-class registry (NEVER accepts `"fail"`, `"unknown"`, `"incomplete"`, or unlisted skips),
  - REAL cryptographic verification via `tools/curator_pqc.py` across all 7 Core MTI Post-Quantum
    algorithms (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`,
    `p256+ml-dsa-65`, and mandatory OpenSSH >= 10.6 `ssh-mldsa44-ed25519`), strict unpadded base64url,
    pinned `{signer_id: {"alg": ..., "pubkey": ...}}` pin set.
  - SHA-1 `repo_commit_locator` is treated strictly as an informational locator, NEVER a security root.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import curator_pqc as pqc  # noqa: E402
import curator_verifier as cv  # noqa: E402
import speclint  # noqa: E402

REQUIRED_IMPLS = ("go-curator", "python-cocoaskills")
CLOSED_SKIP_CLASSES = frozenset({"os_darwin_only", "os_windows_only", "hardware_fido_absent"})
VALID_IMPL_CLASSES = frozenset({"all", "core-store", "core-launch"})
# Aligned with CONFORMANCE.md §5.2 & curator-rc1-evidence.schema.json: rust-core may claim core-store, core-launch, or all
FULL_OR_LAUNCH_IMPLS = frozenset({"go-curator"})
PQC_NON_SSH_ALGS = frozenset({
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192s",
    "p256+ml-dsa-65",
})
ALL_MTI_PQ_ALGS = PQC_NON_SSH_ALGS | {"ssh-mldsa44-ed25519"}
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
REPO_LOCATOR_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}\Z")
ALLOWED_EVIDENCE_KEYS = frozenset({
    "type",
    "version",
    "repo_commit_locator",
    "normative_tree_sha256",
    "vectors_tree_sha256",
    "canonical_ndjson_sha256",
    "differential_digest_sha256",
    "implementations",
    "attestations",
})
ALLOWED_IMPL_KEYS = frozenset({
    "status",
    "conformance_class",
    "canonical_ndjson_sha256",
    "differential_scenarios_passed",
    "crossover_relay_status",
    "platform_skips",
})
ALLOWED_ATTESTATION_KEYS = frozenset({"signer_id", "alg", "sig"})

# Real cryptographic KATs signed with OpenSSL 4.1.1 (ML-DSA-87, ctx="curator-v2:ml-dsa-87")
# and OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") for 2.0.0-draft.8 --self-test.
_SELF_TEST_M87_PK = 'rTdBS893804HmTrlwpcf4acnxmWBxXCTDhDieCDl5w95TxFrE75YWCk3lg-TRB1kgktVe2VNRBuh_cwaR49g55mPZ9theNMZkZFfGMrqEfiNQ6xT7TVUh8B8x0NjWw0nGohJtgYbaTKAW7ENp_fcpIIl4z4Uf6go-cTqXc4-nKW4wFJCPrwkx4WzouhyVcJvrbEEXDXus3YM9aLkYMvMrAJ7eqj3cU3aGSFeOJslx7Dk-gdnGO_YApe5SD8i9TdiMzqQ-eXyZK77jxe9kG4fD8u_CC43H_STKUrX_CsD_zBSZ8HWDJpGn0_NJDxV6t8Fs1Nhv1abxqp6cFKTjJ7ClEbc0Uu4XXfMg-pjLpNxv5GyasTAq-r09geaAt-Q8qg__fiAOg5j6J6xhwk0vT4v-UppMdNBdijYIApFz0ekeZ4Vb2X6iRMyvPEXOFEXHDxvSBsgrGznXLpdtn2P2aAg3Fga2xnci5Sw9GuLQ70ayktWPEENLiqLofzuo5iH0AcVM21XVVj5eHyftjoCwVypiJiENjA1smYKl-xBSsZ-X2gF9tA7pQiIKHtnTK-28PaOGJwkqVU3yEwNZ5_CLPmASwFbfiPeYpSMesFdaEv8TYnzE9kJOXr9WVthNuRAOJ0icJCpTx55I3tX50P2WRFyiQZj15WNTZBu090xLqDexKwyQfuJJ0OEr-xVeGfCR-9mIohdadbL904CqYe7x3aKLTSWdNtpsk63StKFT_iy0t9bGz4jEnwsaceE0qGMmkHXE-fR6nmCOcUCP4QBHlrR3gYwimxPL-D3S__bEkFuB4XsK7JS0TBTKJdoJyjIySaaxPiVZtv2wIOev0LhrCERGsW7mgOOWRepgaITOzKqtOAr3C3xWHOh0DZaXy5ZdgvUUkSFT75hPXkxfJwv4L66q28Tm3H4mLXTvTlwwzLbpFYXpj9vyf2h4m8bgfEICPBPEue983wan1BphShCYCyfLb7OGeripaVK14ScXWfo9TTqMACVNEM7CwqfGfBbClyVR6puxhC0iT4_Q7Ha7I33MpHmcfu7s6bTTYQL4yoq34ub3s1mNCYiCK9dGq9zfYM7gXC96WvVv9JtnGEXR2yQxQfPaMfmIm-yQVa1gRtuTDqITYBTIWulEQ6-FUyzntyASFMFVRuWk110xhBZsi1QWIRozjk-gklb1qzGlzsS8wKaI4kE2pT31cSlbp3D1bV9VAwZNEBetpZjR4n1amJPczv6zj2cOEUONg2R9BORe4VOa9lWWjwgEmlRft-AB9TTL4tUsmAEo-l2zNDM5rvTwUX20PDyICnkAxAkQtFbVtLp7kC0kWVQHG1Lx5_BkpLauXapRx_J6qh7ooNh3C9W9SGUFp8b6ohl9vXNWJ6L3Cm_-5xelR3eiUen7En7A8sms29eQsk4Oc9ND1xJuFq3gaE2UnQ4UEPHV8eL372cdWP5wHrYSFjweTBV7kzSgdhsLhYxgcpuuL52Gs6WysGP1kX6XCOILqTHZCeQfrRfRRuQ3uSQ9Wz0gL5oD1q9WFFXOdmMMs4r9BK0wTIUCuII92i52Z7P-PBPtZPVn5rrLCFa-Vej9TcC1HBcXQR60l4DZngY-GwoCGY9YCpY3uEQDY4JQr2nrA9nIR3JcVCCm0-LfDPZlb9-78jFsqBL6pMIvjjzEDOfLNkmggIkoICO7AT2kshH7VuW_5AnXBHKJr-vJjaGuG10GaPdEgr4rkozQNijG65u7qzDPEYfoYPLXdu8yYf8V-CPqpUebqaTBnIjK91SWBlkmz7L1c3BGaz0ZFa70gQOWG0P3Fh0kd8wl-H4mfa__B-pS0jyppoN0_Nvd2r_R1ZIncL68iurWRe5ENrbLshVjZ0tBmkaGwxfjKR8stAwiO0PPGBUz9W6B9zYb8h_-HGBCaPCyLKTcDpU4EduYA8OYpTHoM32FBjz_HRYMGAsFQ1Auhu1h20RPP3Ul-_RYvsG-AKY64NbJSKNQAXN3sZVd4iT3B6-bCQFbw27B3e-MDriakBYrQJSpLvjbqcjUTFV_pf1lOiXh9LnJyQPt0Uc82scVWs5ZhWR6kCUYa5JhyBfPPzUMyhY8c86nEz-aXzLC8EgBJphCTW7cWdlnkiRufvvHGKaODwc7pOr9s7kNQX2JhPcmvnpWJyVyzTuMadOMPP6Mj7I8qtsYuq38Ns6NJIjt9E7TEIa20iqFYEWNAHlUg2bhRwfkE3uh9_Ff5dguErdFZIllo7YxgWyn8TLAzKCIPWHFmmFGwdO0VHVPDxw1sjVmUuxu8p-_UkYzxmEJ_uT18Bgs2_NUsUUXdtyZyublYFCLSJoVu_EnsV7bwO2x1v53U2iCrWSAwDcMYUhPdBv9dla8ZxgH-NuicI2ZJqtNhg9YbYjAnaZwLVa5mYoOMz9I6D3stQr_9IgSpeZWbB2zF0ElCOiceCovYYnib4UQVhBT2oTFjJJg97KMVURPRR10UHtfBFKZ7Uevy4BRcgEGHnngt2RxKSUh_V-x-jeau7ks2Mov1rDmXDJSd_A_Pmpsb76G2FToGjJaj3Dsd7eGL_dW5bDV1d8wMRh9L0Oxdjv3CBTU-dmqoQbODxeRDnjoaR1mT-TcYiSTa22Z0lupWiQRl87VlLcAhNgQOniCcX02yDfcrd4mSXERlL2W92Upa_ccqza7VpyS9FwMfVxAQxLjLtVjTiyFppbgVQcThmDz2qLh5Dzv_Y-TobwV2WBdwRdT9XTpVFh7xLCBTqAwVaJfUHPqih6crgdHtbWDKyM4Qy6h7AR86i2Y0HrzDAiNEmTeFMElN7s6i-DoBRyk0Kv5-NpONfYVpQ2QitHipzPjMEuOwPrkPXWBnCpvrBwWd3grjhZi8-sXOY-Y2Zta_fIl0-HskBQ_c30YNgEprrw8vzusFwCqUrUSI-z2i0GIYK04irQT008wsVDWrrLgZQWZ4eAOo8jERIlvHF6r66ggYK8elup05UQkI8zpjCogbpFWynW5shEu5oy2YrT4RXNt7UsZeaqtdg3jylN2CF2wcf-Fpv_7CoCbqLEJDxv7Rn7cgU2aFizapxexiyP9W0rXMgFwfNn1Ij0XYhiB8fR5ylw1w0FmSWJ9nEjjzgShSsXrm1F5WP1xj9bnaNSGoxBinmAZJNQ6bnGpu1YMYi0TOpx4D44yndgWxWUM9EJFTcWI1SLTihKUeSj0L8EIi1WCJ_5irfPdogMF3m6uQd5DTpVrcEEL5hzJHjZ-VRIB1w45uHXWUlQxIy3IxnmpULut8YwW7EbW6nkprRzAXiiytytHJsFkwQHY14noRDOxEK9tdVNRxKNZ9nR2tvsu-f5P9N_tphIqJEGUs8WWHh_WhjgsZ3_ipr9kCtfqNKdK3KePXImBupXpaqrYbz5FrZ_IIhKBZo009dJsjtaWeAxktc2mYMJ8wJUI7WBD6LM-lQS0lArXUdpHKbgtd0MlkYs8EsR'
_SELF_TEST_M87_SIG = 'ioqreWkJztwELNtIK4KcrUf9mHn73mUfe79EGXtAHW0pWmSEu4xjafxNN3doiuufHDCMv4IICo0mNaQ0YDB-fAZDqRWtkRBxziw_TrDoHoAeGw60hv8WcjvrZF32Jfnx30esFcrgq2QExrWxO53GuvFE5UEe0zvv3aUSXbXxEUvQfcqj4tUS_wgLS2IcgiAdHtNW7y2HC9n7GIyy2jlfNvU7HQOd9TG0XLqHQKpufmltyVNoX-WT69AzXYCY1s8lD4zyp1lohLG_890hygLTK8CGmZhvGLaKYHTe_JE_Mk3DrUvkLinb95XIO5F0dr3eyzOjNSE19UK1MWVwgvQNOdIqFJWJ1eGEFFnhyWpJ2IMd-m7Qlf8yBKWv7q2eGbPxnoipntBHA6KnLrh3c0O163L6zL7DDbHDGmbmw_QhvkIdajhGTWb8KKm6t00m9YYXtHVjwi29BUNOeniI8Q7I7reo3jqVe8AAmvSao0lWZg_K-9nfnQaZrfrhW_Fv3Lw0JjO-Ojt2MOZNK3qEy6xmE9leFfMey3grKTaKrUIhR39AGulRuHIBIy5iWBHztik6BsIKgTlyda_3v3isAceDbEsfKd0PvfC9zELFDdr8rvW5j2IhTizP4pn17OdGmG-InN5U0ylYouil0j9tviwwN3qdFXBi2kSd07TacBkoZSdI-5fwMsd7U-QLAoG6tnhRf7t7n63Jdxo4U5Y3nSpfYrLe9VCKjG6i_o81dDnbaq8p6R83CHqodqrgfHW9aMgQvj4Q47n20EG33oomBPRU6OZQOKqXyzLgV9o7rqZj9S4qwHh4XwnlIQSrrw_HDo9Ns90EcyuSRFhMuQZcdbaRA1D562scyD8OumvvFL90UXeQmpwCaaqc48u_2LL97DSzjfXyN9XWfC_hdR90uE4g2qdAbnwLowboI1-xi2RMX9si8Pb02KaRQrGTaPQILZfg0pnjb3adcLN3imr3nINzo0frssKwlMd3kPFzmL-rs50r7Iwoasn4o5cBFk6VbFc44LpuHl_coojAEXfOLwWdYF9sAjD0yYfzISQrsMRIFlTvNLlbs7kYYzrU_6VoFugQVZNGOxMN7AENQDpfj3-7nW1pOTtYE7HGk0MEbJ8sSiKbWHOAuqnhU-BKt-U6UNYUbymkOuv331zV4R8uw7rheIXm2G4I3LicrgFR2ksUzA2q8GVFCS5G0Kns2bIAPMsJ_-adf1gjZPlvFH0dn8PSrWaWX7XH6TiG1E2dXn2NEIenHXUMRGkmlM_3ZR9B5u4HvDbcciL_z_c_lemEdwX9jW9QKtMD_XspVDdqYrclhrheOexzk0h2_WBDZuExEwI6LcLgQq8NuWgnjsDYkRiUr5M26dHnf7EqYFr_uzM7ARlwvvs-Lv8HBhbQ5-8fbiM8Q6phocwsUVMoHuqXiqJdy-fdSbz2W91oFbn67OtXezNLmkfj76sqRbET2di_reo28zmqU6Hk_7hZ5zW1qoQ1QLTD7R7l7dULUQL4U7DKn0UAMva-Cn5J7IFKcd7eLpDg83frTRpzsLy_pMO7EoRTZhGQIhxaMfPSt5hr8Kz31V4HgVRpzTh82zOoUQahKVNfZEjQ4bu24__PPKcLr1h_bBIaylO_I1ZazoIix2vIf33qS6RNfeXQvvxZLEUy6l76M94VRbLte6bMd4F_tpe15kNDJojEguUy76Q7P-CzLjyM5NVygIS7AqIsf3zACg2UiI4ujsQt2T8D_UmlY_qOq_fz4vJ3isLQ2q7_DYeegVQUu9_eqZrVYJYpkaTUyCYD1yVGf02mVbuGj9sz-mGhUlirytL4_Cs5Q_-T6RR4J4VS4R0FIG7XsgP1MVmQd5vL4aoAT-YTN5M0gyH-MSAgKFWaC9PdT1z9EhQmt3wLsd_J9xyrpBXzZEn_HUdVXUz1f8TDSsh7Jfdwg4hSG7XhoRLk0MS-MYLG5sCpzhsKCLT0jO8ey94nAWznmyrRAKnYQpPrKNkvHr_H_PpHvz-CUVG3ARVKkwckCoYaZ4uJeXMb4PphLPaaRdURMNhhZzbnDuXORSB1Sp9aYJ6jJ8XtW8WkQWL_uvKSpFSijtcSHqeDcwWDwnrgFPF4UqeKQewyAphVk77LweTZal8Vepmg4knVaosmlybA50bouJDcqpvfSRX4YbsZnEm8I9xuCX-gYdnfcFaABtXbEWsd_DJMKg4FaKGsuvc-WWOpAFJP6D3mMzWweHx5pfKz1T0tjMcOIV18Cwiazxo6YGTlffJv2VeGyucVFhVH6yLEThvbtgSRMNoJ932qmEat0OM6kh9mrj8zO_qvMV58FYu6nK8EWJcu3WDKTe6jpOM-kKbqGPGPyAeRLzcXhU48JTmMDAOf1I9SCyKVI8V5zgI77Lt1b6w2yaAdZzVKmdmR4V_gS7lv0knn-UJVNPNAfzjCjnJyYioZdpSZnuMmnhGmF3VxNfxanyDaOfQ1rGf1y9NVq2jvoJnEE8OqgabI7a0014DLmwx89B_wk9l6D0qoqWLfMsLoLS2h4kLFpJhOOS7NDXt9rvgX1NqISil9TEk28CjeTdpkUNYpWMDUV0Q7OPR15JaqXhiMX-kas86q8RqrAGwuQuV_5rYKkXvl8BNJ_1ZKKhLqHeQsd5Kpp6gHtvjTtAyIM6igHIZDQin3R5nCaqYeqbn017d5QesAXRW6RxulsKGPmNiYPKiHouS88oPPtVE7zsn0I82EIRPQJRwrBZRM-t82Wbxlw4iJHXiGdNMPpD-Xrts2aX-HHYBnVyxDd_kJkWOvIGa2HrCb_7BF41F6xqYUO3i70YAggzLOcTNDr3_wicOMzhga9GuFShuj0dmMxUjEgnNsBG6X5DvuBPDWplpvl66LHAhSybtvn45LrNAshII7JZyvjAMx_4wzADF9iQX-Il9TkfgMWzZPSH8fbKc15Wlb8CUDj3ZPcB0y3GeURSWN5wjK4mAzsJKkOOpnZQUqYVTthzJewct7fH7L_C0YkpsnFFbEBCO3TFinl0j0gpI6oacNGt2H5X28UAC3QLdfxKLZt3OR4NpwcOjIKnIE_lBoZSHBc6l4RhCBs-0i4v32OmVBMHok6i10G5o3jo7vKTKPT1iSw2Ahg-2fOTpTTIrZFFdLNHSxqxil0M8361K5kQ2V8ZELcyWI0LTIBrJAiJtBWZoYriQ3nhX-Puqc03RRH3FximpshtCwDnlz8RsqIPkSmIInwQaSUr6OeeiW1DqUpOWqglaJUy6MJcrr_pNM7PYaS7tyeuLJQovw-X93-OR7BwbQr9yVtuygHft2ZWqJpqHHX5ZGcfj7NVs_nOmE-9dkGhZ_uTBzHiNjrT1TBCKEHgj9hhTXd0BCKCX9qku8ftgjnFWchwnAzstN4Y6429_5yOK3AJ9g5jd42Fc6rEEkziJC1b3g5HwXXf_Cq9VoPgM7SI8J-kvESgm4kDiISXRw1Odsb37peeBCWCRGjYQ3jwBPxOF6AtSyQOFQDZpqZMBSSzeLiR1kUnzDO3qf_LknO9ybSoekTxFy_oDGtr1CD6vAN-rXkum_1tq2QZAiXFhRLZrnmyjwIVAZHhZbqUYaVGsjXYSVtfQ3f_F2u3TxdiR27-wh66fiNaSpDc4jO1IeQYwPyWzB73HKHvirXti5xrsIU-rEpbH6CSIhdFty_VW8Ya6QmGVGP_dgj7OQHbM1U1pwfxTus5MWzGFH4usdrZ5WLbKGaEXHpVylQjbqBrc3Ta25H3DCJqty6DZYq2MJWPc2SChvYo6EzxQi33v8HNs47bjHZLUiVj4qYx7ke97BNcK4ZrGBf_WBoTCDaTkJJt6bv8VQfSD0B-6UvPly07D6XVNnBG6bRsAYq1xVB8r0j-Z8xeQZaSF00mAa8_3zaYEuqvmycFv9c-R5eZJdCSK1VVU9MI8OOFfzfxMoWvTQI-Gs32xCveTvwS3zT7ZjFPjZc_lxlfqPxgXxZxuiYDYQ6QYIizNYyZBKTGrxjc_R4Uz6iXyx4oEpJ0mspVK6ur3TdQCIPqNFhrrGNmwiXacczDk2I5hhwBxW_74Fggb0cPaDiNc2216Lm_sMMRMYjMam7QGsqX35SRn0nRZLMHhzVAw9q4vKAPSNxa1-FXSDb667OOS8f0Yf-YfjuelANWuWedkJeorit1IOoWdUxGN4FebTWY95bzMAnUJ8o184Bwghs7XurCNQ6AiU71ozivlQZ5CtJEoaMPjAFSDK5SNIZR4d3B92TCV11dqrTBmIjrBZdzZpdbY5CdlKY33zVCLHS-vRDUrmIy3deRbRMy1jUt65RMce7m_t0slNh5vy_RjQcg9T3E8FgyDTsEtVOhVFomXqWaCSKBKGjhlPCyBQ0Acj6ynemiYpwZXPAttvJJynHNLnbmGGI-ZkL5dHh6wCz_qKKdqdCXeIrE7_4bFwN90QfPlMwTHbcrs8Y53kH9-hWc2RtJChTNbtvPPWyJI3aNd32GNFK1HqVsE1OG40gNr0IAhb_x4AHmb0fe8m-4XiW0NAeFViGq2TCVtmbiPWimsN9wwZ_Whv3h5lYmYD-i5DJRUWdrMnbCw8dwAPskcOHWcwtzVrhdHPPj15gimpjq9o2JBU4NXcX2A6riPMSXWG4C6MeTNoYkCPOZDyqfwgyrqyXLTMmeqngQNDRhKc8PS8YagM6p-0nHzFwHYfqWB6EeFlpv3pTiLc5UN5Etv8_cbPC2O8rzBgG1j-G17K4rIRwdwd5HrMwdn6cb3vpJcJGvgSY-exCNfjJh5XH_G-B24iudXnlbASaHjNNUtcblgXawBX_5ma6EJ1qNgb_9Ny31tjTGdZNZ60QweiVDCP42zMKthLT2iejboTC14TpSdRwjBKa8APab-FS2hBzltp5l8OQx-CnjtYsVidr_ZMtMRCi64fdvKHfBFMkEgVM0NAZWR7BFZ3Gx1drcXcZQWUgKewuPmRv3BkTwycVaTGtKk94u5CEImYdHmwJso1zlLkME1YHICvUOvbBnd2gmR65koFxUiI_x1Ehie_LTVcNdgEf-Y_IvOq_0wUd2Wf5k18wnKI9pY8eJBHAP67kc2SmAwhZTFEj9pa-pzkbmKaJ0RNXJudF2ELTQ2s42Z2gfqA_iqBgqmhEN2s5FuBVYaQ1_-AnBHgwprUryTpQWVis05DGY9dukXvMV9syoOo6QKr7evirPQyRupE-bHnC4qu4cp-ZnbfifZ0sIIKUGBLkJEFtnwE9nlJ4VDHV4XFt_6VmTK4I059hTBocvJZjkDyU8eSH3av3p7tjJqL0scTsY-sCyus32MhNMHQWQQMT5iYJ9-2rQR3RI2e2FNaUZdiVpsqGggR90RIxZOvPrx0YGcnBe4cVSiNcLoGn9jqtoXiRXwozPxRHFyq9q3Iffl-d5hp--Q_DHZF2Cpg4gRWuZb-97Nh4r59ORU9exGoDnBAXhLpw1AmXrtqW5VWRE9Bq2KIM5tYVtHYOk0DqN2E2aEs0-WZEITEHtgOwbLp9ttOIjeOwtlDdCAqapNzmi4qH_DfqESDMbXNufynXPRFNmenN_RfRg4Tkc34AgTEuypYlIA9CwpE3svNIO7t4XPdgxikUt_hK-BQ_rWZ5oO2UO67dOth6NzV2E5ADOFN6Woe-sW9sAy_X-TJqus818JA0uyhObrIV4yWMss0XKczYXnMbujnyHKs4AvXVSkMZzmpzHfPHE-w7gs4YQHBzmnQY19ArnxzmHpO4K96lsm_JWvzxnA--rSTD2aMI6UlQvCl382eT_frnRwDv5ousWcyf6slMCpqQp_zXil4PJpEZdD-M4O4q3GNq9KQzbVbLs7hZWPECnYWUAhURDraAjYA-J0jJE0EVxc4RlKMNSs3sQdnGN3uJNb2Yi88ut4661-1Pb55ux6blsbBVDUEk5o4zW1sj1Ewc5aepgp96DZ1QOe1zfNrJpJb5Y9JXBoBoGi6w5Zp_rtU3_lklyWo2u0BF8TNTZhq4dLfJNlETU5Wzi4xjNmQ6D5V267bmEVZJ9A22LGg3agnTQpV4M88PZCudRsjvkr5A1DNXwSoZUnOprdQqGE8UDYBOj0seNZrzm9VfI6d2uQ1d7TG-YPuCVWRxcnq8_8GB2OmEiEniq_HQ64aLzZCYYaIk90AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGCw0VGR8hKg'
_SELF_TEST_SSH_PK = 'pQl8ylJOVg7juenCryVGX-I1gE0qtfiQDHuo1Mt_IjPSdu96S14MGf1-FPSLtEyk40I1xa3TSVxMhSER3DwxYet0VU5d9iS61tnAsXxG_bfFfVLf94aVYJy6x01cIkL6FoSj0XElfZeExwh-oWKmzE3h3zGYLTjtCkCxu4IUZekH1IlgoHeO9wEhOuP6RUgE4xNgORtrwEtKOaHGo7KJkRe0R-IPcbTdHHiINNykmebeskbJO5sRRLhtKQc75IiHTCWXF2tQ_VRa-_d1QWGvZcAmJPg5ONX01nMutX8ZG5Lv73jMXTmyWYAIILfOjEIbbOKl24xJ9c1f-WfqWUrj6HEBlcaAY7ZYRq-hxyZyTQUlRDD3q3tjR58g3pNW4Mi68LxAOzjzgKPwQyDXzCa1eh1ygkHjGOhZflm2qrRtjo4DK6ilSqYZksyCSSM1sMGaZQAtv2GURkSZqA9YefHHRq_ruIajzxqwfdlKEmcAIsCpiC_VOOBHk-MpEPReLKykPU0Uk18g9JlfKMWXU3Qlj08jbWImiXV_bL185pBaorIpXSkbCjfppgpCjDjkMcTPMTX98yINiXB-L26P2McQ2HwXeDLnG0jDtFFAPvooEXGb5yf8nqC9HP_T547fVijLBSpHnAgiRNdEjxk9h9_m5f_5xJU68g_BKgCprr0bIozmtdiS1yK536RRzAVjHFOww9UZNdzlIiL0NUHFsrF_2qR-8oEgz6iuGkDJoIiHX4rhJqWQMEGKTcwsgBqaZwdK3Os_-DGT90veLEAlAP-a3Tb0Tet0WTRwsedc_jTn3Wp3U0qO3p-wxegjbkyWnDCrAMUjZTSYSTRI8_7ujPufM8r40ERPD5FluSXmX54IchFUBQxd6anNbuDhLZIqZN6nDyraPbTp0M8ULq3c05S2y2LepSHiedEd2J7Q0tV5jsIPe-O9DwgXMKabGy8jspXhcGBCvQRkhn9jVDeNOCU1GxYK6BUkODC_VfHAucDXIksUklTUwXrTg4pFVkCQpcYmHJTRmS1nUoPgD34a1BNRnmaKUgwVcqJUYkxBSG5iBsSOG_zJc60q_nP0B59yiZ0Bpc2kdMs-iCcdn5gj2yhZ-sXozbgiVx494bRvFg0EvzX87-RqhxZYmExttaOobhXAV-5ciBhagvjkUnDsa9So2PuDaKXwtpT99EiYdUTdUKbo_qQWod0H8nnIe9Bikn1sP3v-5jbJmUxXKAtQsEZazSHNnn06Gaw_nCKIFpF7MIt8OPsszFb5g_i0oWWoLFzuv6WIX4Z7yylMghrabenJh6HgsNEre5B6zktfOHovJG5u5KhtfwzOeuqU1bLDAh9n6OBtq3aSQEN0Y8BjW9vCpx6koIFJqtDDfZ9Df_Lg3mhplaeRcGcFEQAeQAbP0Axx8MA8T8a-jfaLVFIsC4CStMFO_ha6p8QiFzoqkOHtrjuKz-P-ZKScDu-Po-C4Tlgn7J0Kn7n1W-_tTsh3olpGUPCPxDkxQIruyqBpzN5Avha7AmzYXI1QZaF9g0lkgTrVACux8wocea2uDxepSSZkhhpDU6sWFOcmPpuxk6_38-nPWDb8JKx5skGLvMaHXzEQeSUCjNRtXN5efDQKvbUy40HXFCDj0veOF2GVS_uV9bVdglmWyRdEaofWD21UlgH_vmmg8vxuG3aqsuN1zzQKlF1UxsipVJEADHzZG3einxr2p7nD6Im5ca7C6xtLQ8tinuLy6XpwKsRJNBG8_Ug36xk289o3zXAOO7yNxGwYNcTJhOMa-3qnQ7BEtGuBIMJO'
_SELF_TEST_SSH_SIG = 'AOxtTRtwgB17DuZ2pFmM6JSYnTWSE-m89f9JYkVSife1DXdiKUHHO1nkuxIcv6-esvhkQG54u77GKjUXwCfZ9el44XdnRliSSUetRdAA_7lzwt3-fkhPuxglSwTp7j8e4nUIYG9Xy24oHGA-KztPXkHozxKmkpj9wn-ebpFug5vUhcppho5CuSgVEScfjtH-B0KNZEuM4G7tUpQhwjOrn_KsFHNnKlaak51n96wkCOcyLIk_WWumTE20eEa-L8r2Q-hSDckNNqcPngqec4w_NtdHWUOvMicfiLyvk4FI6qy08OGFoJ6KGUtZO6x1TF-dPn3OIz9u5DPYDkHcJLysT-aYScHpcmj4kzr40kl0Zna0pxzNnzAhraksseBkmmbLo3JqzzUEjnPxcGwG4AKCy13OZjLc4tqS0Ru88WYBg5QHEf-AGX_yYFLZfI6fy3vKQOkWr-zclZt-ybPxHjmHBdv83Gy7g9msKT70uO9oDq0rWWPilA1ygpxGLs4OadJbr5Jbl0E0qsFqjuwHOP0HXNRXoBwlpRl48VyZci9Ymbfm6YaH9XGJBX6IRm8f-hjJLr5MuGvy8i8uRwpRxStAsYfFWEXjfQtqG8ddUOUlDpUPMefz8Gh6bd5FtDiwleKE5nxJUl7DAacv96VG5xtHzlSUbqhuRk-DJRqx4WWuT6IKoHI0eERPjwZrtF77zkC2nag0obbFnsywLBJoN1AVJO8DvsfnKpgMrKAMUEyYsUrPRqy70ZHonDv7kqnwZJ3hUmfFd17ZpwUgYH68lfhlms3oxGcc4O_2dZR6-dvWlDXFq0tWvBpGNQgX4bnSnXBCAOw-L9klu7cHOzc8Km9IJCaojwsw_GXqUJ2xtsuA8tFNwh6q7kv4JOHRUe-nyHtPsKOaMPA0rWbQ5yY-PQGggxQcoyZMcQApMNudVyhnspA6oqov1pVcyYPlSzxQXYMX4xv-XzTQeT8RZO3so3Iff36CchQpC9kDSwW402_HFsaPX1ZpA4d4-tH_SDcmsrbQ8biN0vhy4OI-SLjWGR4yO9haoCCtn4b4Iln3uTS7CIxx42eBBX0cAZyrVV8z5zvJdIUe2qBjnWTHJ5ViZfCVTmFh4B3L8D92cr8jJ52w5oXV-jVnBnkTNiLtw2iCkAKkwtcMiC1y-RBADFm-OKtLRbq1C0TtxOm_Y8tkbJ5T7bHPVxhzhXwLO2xNLwgERtvu3nMJE3UmDm6UFwksBQdP1Hj8n9roEYHa-Ngm2GYWu4T0mWy7K2GCZKAw6KVu3SKpw12IBpehIXeDosjVuD-6t1uY6VNXO8pAdaT5OMDNiVyMuNRdbZ18BXqogLqzbtKcuDW91cqQCjuxeCqq9nbYaZmipQeqJrFQWFFub2xchiEqGTwT2NrZ5eppWE6oaZox7Vi6pGZG3tTiB7u0sUrXstmAsVsCHY0qy66g_tlXBPjmxVkfdl7stm8_K42q3x6hcsWI63RAIhDXgCxqafpZ_8T6wQgPH9791gNrNonrADFV_wsvTQs7DnMF4_JP8rfywvMQDBbwylyBkJv9p4cqIsIorqqA2NQx3weQRVVt4ocCrgGsEDitku1xBrOhBAPI6qB_AnegmUQ8nhr4cdh-QyPyK8BFCxrXGMf3p9G8qEyaSuIBp_tPSZm-IGuVEXq1HMz_FBPRgdJ1_q-sb6nfFSemVty6kou9PgtwcqC6G5HDNocKp8NutxRMwbL9EjAL7VPMeSbfikt0udBMF7_e2CqhixYXmFSDKn92kZqn6lT0kPvAVJotZ79bUdm0Th78HNf-bxhZEd0JDIeRFJlx-0CMZ3GH26YU7gaRT3Z9Yc4Scq8oAcXNAeJs33YDt0k2iKgcHhmcR_vMJlUrZbtaOqVG0N8c17dkl-N9mrvdpWk42ZNmKeb5zzrkofDm1NJvtfAvHI5YPMn-41cjllOQDAoSP4N4nGovjstLcSwSoJ5qdEsG5fj0reM41gG5EoxOyik9snLFkVERcCgckmw6v9M12qR4_QTlFU92kTcCrV_QzESG1i52ps_-WoF1oodwBwVBzLMjNdUn0X3n8NEwYZ5NJKDKzHGSv-UO-tMixHouflwcPVKyW-lniU4DiGgALykZtdLkfmzozn9GHezFijx27dNFLLg3ExdBL10embDZMNIvCl_X4lx7N_JxZ1NuXN1sOQJXOsWMWNDj5xZWzrFIjN3j0afs45igR4OtxG-ocIJWJ4EqfjJypNwLKC-Gx_UKLli0ZW1b-ciCGzndgsp6-5008Zzmt-0CN5Oc9XmomGFEy9BLT_f_OYNCPsBFesmAsYPQvyeZ43Mhk4wty_2N9_hqQxDt3wYksrAaGuijRqNM3lC9gm47K96vkyE3DRXRvir5IrCqwWhmcTVFpsyIfMBgP-F1NRJLkymKFoNALyfb5sG7M03vazsBFdPORB-pYhpMvVPeZfez4Ixn8DU12erD5odSVuIBmRxfdJVqyYBfqG4bmvOvEeFJ57gAh3GwYv5a0_oQL3Rp9Sr24wUGDAapkXOH5F7pCSP6WbSL2i328QvO66wjRmoDQG2Eniiiik5aG0oNpFLQXpegX74CzJizKKOazK-xx8ZRy4OoP1kxFb8BE3PdwwfoEgoCgitEORF5zp_IyK7jBzIwgS6BafczGaZ_dV6NXnvr8l7YdI_eJc1sjNjE9Wd5Y7hbCsPiFHD1pji_NpgtOmRK_uOytFfqvrGYMiPAC5WnYxPibhh0xm3gH4kOMixPsUhOXD5KkH_-KhgYo_omk3Ncicp3AQ6FR6VrjpPBu1qDUNkzTH5vRG3KYg1g76zNKUK35wfjoO1pjmW6ZLFkyk3dvghmhA7JSj9DNhmj4nSohfR90v14nIwnKlfKMhjpIWNXTFXeAvgXmoGS06YHN4XS2huTULcWZlyU3XJ-MgQWvkCjCxHbThc3ZWTwDYdTDsJ4zjt8RhqbZKiM41L-uHaL5wyEpYnwBMVtygbcHSAv2UPpAudh9gYMNI-eQrbnGyeZ4VrqvQh6NKm3xNM-H9WmYRn2U-snLIX10kMFNj9nHEGIHUz_1UzsuiwpAUsTEiY62K960xRxyPPoSJ4nNSFiUP4TASgY8EAZPP7jJF5mLmgeMkRamrDB3O8KGG1xf5WXpq-3uhQcJSo9PkFRXmVxdIOZqaq65-jx-REuP0xacHaEkrS45vkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAkUKTZKvTI1rt5qaHT2ohcPKcdohn2dWEdzfeZrfJZCPBuPh1KohcsLZoXVRcV3mBxWCb-aY6GHRSYnRy5PZJBMqkQK'


def _has_lf_or_tab(node: Any) -> bool:
    if isinstance(node, str):
        return "\n" in node or "\t" in node
    if isinstance(node, dict):
        return any(_has_lf_or_tab(k) or _has_lf_or_tab(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_has_lf_or_tab(x) for x in node)
    return False


def parse_strict_evidence_bytes(raw: bytes | str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse RC1 evidence strictly via SPEC-01 (no duplicate keys, no floats, no NaN, no null, no LF/TAB in strings)."""
    parsed, err = cv._parse_strict_json(raw, forbid_null=True)
    if err is not None or parsed is None:
        return parsed, err
    if _has_lf_or_tab(parsed):
        return None, "WIRE_STRING"
    return parsed, None


def verify_schema_ids(root: Path, spec_base_url: str) -> list[str]:
    """Verify every schemas/*.schema.json $id matches exact <spec_base_url>/schemas/<filename> (W1.5)."""
    errs: list[str] = []
    schemas_dir = root / "schemas"
    if not schemas_dir.is_dir():
        return ["missing schemas/ directory"]
    clean = spec_base_url.rstrip("/")
    schema_files = sorted(schemas_dir.glob("*.schema.json"))
    if len(schema_files) < 27:
        errs.append(f"expected at least 27 schema files under schemas/ (found {len(schema_files)})")
    for sp in schema_files:
        try:
            doc = json.loads(sp.read_text(encoding="utf-8"))
        except Exception as exc:
            errs.append(f"schemas/{sp.name}: invalid JSON ({exc})")
            continue
        expected_id = f"{clean}/schemas/{sp.name}"
        if doc.get("$id") != expected_id:
            errs.append(f"schemas/{sp.name}: $id={doc.get('$id')!r} != expected {expected_id!r}")
    return errs


def validate_rc1_release_config(
    cfg: dict[str, Any],
    rules: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Enforce DEC-01/DEC-12/W1.5 release readiness in non-self-test RC.1 gate mode.

    Always loads live normative rules when `rules` is None so RC.1 can never pass
    while any Core normative rule remains open/deferred/TBD.
    """
    effective_rules = speclint.load_normative_rules(ROOT) if rules is None else rules
    errs = speclint.validate_release_config(cfg, rules=effective_rules)
    if cfg.get("status") == "draft":
        errs.append(
            f"RC.1 gate refuses draft status (version={cfg.get('version')!r}, status='draft') (DEC-01)"
        )
    sl_pin = cfg.get("seallink_pin", {})
    sl_commit = sl_pin.get("commit") if isinstance(sl_pin, dict) else None
    if (
        not isinstance(sl_pin, dict)
        or sl_pin.get("status") != "pinned"
        or not isinstance(sl_commit, str)
        or not speclint.HEX40_RE.match(sl_commit)
        or sl_commit == "0" * 40
    ):
        errs.append("RC.1 gate requires seallink_pin.status='pinned' with non-zero 40-hex commit (DEC-01)")
    return errs


def _has_null(node: Any) -> bool:
    if node is None:
        return True
    if isinstance(node, dict):
        return any(_has_null(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_null(x) for x in node)
    return False


def _jcs_bytes(obj: Any) -> bytes:
    return cv.jcs_encode(obj).encode("utf-8")


def _evidence_digest(evidence: dict[str, Any]) -> bytes:
    body = {k: v for k, v in evidence.items() if k != "attestations"}
    return pqc.h_tag("curator-rc1-evidence/2", _jcs_bytes(body))


def compute_vectors_tree_sha256(root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for p in sorted((root / "vectors").glob("*.json")):
        rel = p.relative_to(root).as_posix()
        h.update(rel.encode("utf-8") + b"\x00" + hashlib.sha256(p.read_bytes()).hexdigest().encode("ascii") + b"\n")
    return h.hexdigest()


def compute_canonical_ndjson_sha256(
    root: Path = ROOT,
    conformance_class: str | None = None,
    suite_paths: list[Path] | None = None,
) -> str:
    cmd = [sys.executable, "-B", str(root / "tools" / "curator_verifier.py"), "--emit-ndjson"]
    if conformance_class in ("core-store", "core-launch"):
        cmd.extend(["--class", conformance_class])
    if suite_paths:
        cmd.extend(str(p) for p in suite_paths)
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        check=True,
        capture_output=True,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


def evaluate_rc1_evidence(
    evidence: dict[str, Any],
    *,
    expected_version: str,
    expected_normative_sha: str,
    expected_vectors_sha: str,
    expected_ndjson_sha: str,
    expected_ndjson_by_class: dict[str, str] | None = None,
    min_diff_scenarios: int = 1,
    pinned_signers: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Return list of fail-closed errors (empty list == ADMIT)."""
    errors: list[str] = []

    if not isinstance(evidence, dict):
        return ["evidence root must be a JSON object"]
    if _has_null(evidence):
        errors.append("forbidden null value in signed curator-rc1-evidence/2 bundle")
    if _has_lf_or_tab(evidence):
        errors.append("forbidden LF/TAB control character inside curator-rc1-evidence/2 string")
    extra_top = sorted(set(evidence.keys()) - ALLOWED_EVIDENCE_KEYS)
    if extra_top:
        errors.append(f"unexpected top-level evidence keys (closed set): {extra_top!r}")
    try:
        _jcs_bytes(evidence)
    except ValueError as exc:
        errors.append(f"evidence fails strict SPEC-01 JCS canonicalization ({exc})")
        return errors

    if type(min_diff_scenarios) is not int:
        errors.append(f"invalid min_diff_scenarios {min_diff_scenarios!r} (must be exact int)")
        effective_min_diff = 1
    else:
        effective_min_diff = max(1, min_diff_scenarios)

    if evidence.get("type") != "curator-rc1-evidence/2":
        errors.append(f"invalid evidence type {evidence.get('type')!r}")
    if not isinstance(expected_version, str) or not expected_version or evidence.get("version") != expected_version:
        errors.append(f"evidence version {evidence.get('version')!r} != expected {expected_version!r}")

    rcl = evidence.get("repo_commit_locator")
    if not isinstance(rcl, str) or not REPO_LOCATOR_RE.match(rcl):
        errors.append(
            f"missing or malformed repo_commit_locator {rcl!r} (must be non-empty string matching ^[A-Za-z0-9._:/-]{{1,128}}$)"
        )

    norm_sha = evidence.get("normative_tree_sha256")
    if not isinstance(norm_sha, str) or not HEX64_RE.match(norm_sha) or norm_sha != expected_normative_sha:
        errors.append("normative_tree_sha256 mismatch with current normative corpus")
    vec_sha = evidence.get("vectors_tree_sha256")
    if not isinstance(vec_sha, str) or not HEX64_RE.match(vec_sha) or vec_sha != expected_vectors_sha:
        errors.append("vectors_tree_sha256 mismatch with current vectors/*.json")
    ndjson_sha = evidence.get("canonical_ndjson_sha256")
    if not isinstance(ndjson_sha, str) or not HEX64_RE.match(ndjson_sha) or ndjson_sha != expected_ndjson_sha:
        errors.append("canonical_ndjson_sha256 mismatch with reference verifier")
    diff_sha = evidence.get("differential_digest_sha256")
    if not isinstance(diff_sha, str) or not HEX64_RE.match(diff_sha) or diff_sha == "0" * 64:
        errors.append("missing, zero, or malformed differential_digest_sha256 (must be non-zero 64 lowercase hex)")

    impls = evidence.get("implementations")
    if not isinstance(impls, dict) or not impls:
        errors.append("missing implementations map")
        return errors

    for req_impl in REQUIRED_IMPLS:
        if req_impl not in impls:
            errors.append(f"missing required independent implementation evidence: {req_impl}")

    class_ndjson_map: dict[str, str] = dict(expected_ndjson_by_class or {})
    class_ndjson_map.setdefault("all", expected_ndjson_sha)

    # Validate EVERY entry in evidence["implementations"] (never silently ignore non-required entries!)
    resolved_classes: dict[str, str] = {}
    for impl_name, entry in sorted(impls.items()):
        if not isinstance(entry, dict):
            errors.append(f"{impl_name}: malformed implementation entry (must be object)")
            continue
        extra_impl = sorted(set(entry.keys()) - ALLOWED_IMPL_KEYS)
        if extra_impl:
            errors.append(f"{impl_name}: unexpected implementation entry keys (closed set): {extra_impl!r}")
        if entry.get("status") != "pass":
            errors.append(f"{impl_name}: status={entry.get('status')!r} (must be 'pass'; fail/unknown/incomplete refused)")

        if "conformance_class" not in entry:
            errors.append(f"{impl_name}: missing required conformance_class (must be 'all', 'core-store', or 'core-launch')")
            impl_cls = None
        else:
            impl_cls = entry["conformance_class"]
            if not isinstance(impl_cls, str) or impl_cls not in VALID_IMPL_CLASSES:
                errors.append(f"{impl_name}: invalid conformance_class {impl_cls!r}")
                impl_cls = None

        if impl_cls is not None:
            resolved_classes[impl_name] = impl_cls
            if impl_name in FULL_OR_LAUNCH_IMPLS and impl_cls == "core-store":
                errors.append(f"{impl_name}: conformance_class='core-store' is insufficient (requires 'core-launch' or 'all')")
            cls_expected = class_ndjson_map.get(impl_cls)
            entry_ndjson = entry.get("canonical_ndjson_sha256")
            if cls_expected is None:
                errors.append(f"{impl_name}: no reference canonical_ndjson_sha256 available for class {impl_cls!r}")
            elif not isinstance(entry_ndjson, str) or not HEX64_RE.match(entry_ndjson) or entry_ndjson != cls_expected:
                errors.append(f"{impl_name}: canonical_ndjson_sha256 diverges from reference verifier for class {impl_cls!r}")

        passed = entry.get("differential_scenarios_passed")
        if type(passed) is not int or passed < effective_min_diff:
            errors.append(
                f"{impl_name}: differential_scenarios_passed={passed!r} (must be exact int >= {effective_min_diff})"
            )
        if entry.get("crossover_relay_status") != "pass":
            errors.append(f"{impl_name}: crossover_relay_status={entry.get('crossover_relay_status')!r} != 'pass'")

        skips = entry.get("platform_skips", [])
        if not isinstance(skips, list):
            errors.append(f"{impl_name}: platform_skips must be a list (got {type(skips).__name__})")
        else:
            for skip in skips:
                if not isinstance(skip, str) or skip not in CLOSED_SKIP_CLASSES:
                    errors.append(f"{impl_name}: unregistered skip class {skip!r} (outside closed skip registry)")

    # D6-HIGH-01 / W1.5: At least one participating implementation MUST cover conformance_class == "all"
    if not any(cls == "all" for cls in resolved_classes.values()):
        errors.append(
            "at least one implementation must cover conformance_class='all' (0% optional-module RC.1 coverage forbidden)"
        )

    if not isinstance(pinned_signers, dict) or not pinned_signers:
        errors.append("missing mandatory non-empty pinned_signers map (fail-closed)")
        return errors

    atts = evidence.get("attestations")
    if not isinstance(atts, list) or not atts:
        errors.append("missing detached implementer attestations")
        return errors

    digest_32b = _evidence_digest(evidence)
    verified_algs: set[str] = set()
    seen_signers: set[str] = set()

    for a in atts:
        if not isinstance(a, dict):
            errors.append("malformed attestation entry")
            continue
        if set(a.keys()) != ALLOWED_ATTESTATION_KEYS:
            errors.append(f"attestation entry must contain ONLY closed keys {sorted(ALLOWED_ATTESTATION_KEYS)!r} (got {sorted(a.keys())!r})")
            continue
        sid = a.get("signer_id")
        alg = a.get("alg")
        sig_b64 = a.get("sig")
        if not isinstance(sid, str) or not sid or not isinstance(alg, str) or not isinstance(sig_b64, str):
            errors.append("malformed attestation entry (requires signer_id, alg, sig base64url)")
            continue
        if sid in seen_signers:
            errors.append(f"duplicate attestation from signer {sid!r}")
            continue
        seen_signers.add(sid)
        if alg not in ALL_MTI_PQ_ALGS:
            errors.append(f"attestation {sid!r}: unsupported/non-MTI algorithm {alg!r}")
            continue
        pin = pinned_signers.get(sid)
        if not isinstance(pin, dict) or not isinstance(pin.get("alg"), str) or not isinstance(pin.get("pubkey"), str):
            errors.append(f"attestation signer {sid!r} is NOT in pinned implementer-signers pin set")
            continue
        if pin["alg"] != alg:
            errors.append(f"attestation signer {sid!r} alg {alg!r} != pinned alg {pin['alg']!r}")
            continue
        ok, err = pqc.verify_encoded_signature(
            alg,
            pin["pubkey"],
            sig_b64,
            digest_32b,
            encoding="base64url",
            domain_prefix="curator-v2",
        )
        if not ok:
            errors.append(f"attestation {sid!r} ({alg}): cryptographic verification failed ({err})")
            continue
        verified_algs.add(alg)

    if not (verified_algs & PQC_NON_SSH_ALGS):
        errors.append("missing verified PQC attestation (ml-dsa-44/65/87, slh-dsa-sha2-128s/192s, or p256+ml-dsa-65)")
    if "ssh-mldsa44-ed25519" not in verified_algs:
        errors.append("missing verified OpenSSH 10.6+ hybrid attestation (ssh-mldsa44-ed25519)")

    return errors


def _flip_b64url_bit(s: str) -> str:
    raw = bytearray(pqc.b64url_decode_strict(s))
    raw[0] ^= 0x01
    return pqc.b64url_encode(bytes(raw))


def run_self_test() -> int:
    cfg = json.loads((ROOT / "spec-config.json").read_text(encoding="utf-8"))
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))
    live_norm = speclint.compute_normative_tree_sha256(cfg)
    live_vec = compute_vectors_tree_sha256(ROOT)
    # Exercise live per-class NDJSON computation via curator_verifier.py --emit-ndjson (fail-closed check=True)
    probe_suites = [
        ROOT / "vectors" / "wire-jcs-and-hashes.json",
        ROOT / "vectors" / "homes-leases-and-run.json",
    ]
    live_ndjson = compute_canonical_ndjson_sha256(ROOT, None, suite_paths=probe_suites)
    live_store = compute_canonical_ndjson_sha256(ROOT, "core-store", suite_paths=probe_suites)
    live_launch = compute_canonical_ndjson_sha256(ROOT, "core-launch", suite_paths=probe_suites)
    for label, digest in (
        ("normative", live_norm),
        ("vectors", live_vec),
        ("ndjson-all", live_ndjson),
        ("ndjson-core-store", live_store),
        ("ndjson-core-launch", live_launch),
    ):
        if not HEX64_RE.match(digest):
            print(f"RC1 self-test FAILED: live {label} hash invalid: {digest!r}", file=sys.stderr)
            return 1
    if live_store == live_launch:
        print("RC1 self-test FAILED: probe core-store and core-launch hashes unexpectedly identical", file=sys.stderr)
        return 1
    min_diff = max(1, int(floor.get("floors", {}).get("min_differential_scenarios", 15)))

    # Strict SPEC-01 JSON parsing tests (no duplicate keys, no floats, no NaN, no null, no LF/TAB in strings)
    strict_bad_inputs = [
        ("duplicate_key", '{"type":"curator-rc1-evidence/2","type":"curator-rc1-evidence/2"}', "WIRE_DUPLICATE"),
        ("float_value", '{"differential_scenarios_passed":15.0}', "WIRE_NUMBER"),
        ("nan_value", '{"differential_scenarios_passed":NaN}', "WIRE_JSON"),
        ("null_value", '{"extra":null}', "WIRE_MEMBER"),
        ("lf_in_evidence_string", '{"type":"curator-rc1-evidence/2","version":"2.0.0-rc.1\\n"}', "WIRE_STRING"),
        ("tab_in_evidence_string", '{"type":"curator-rc1-evidence/2","version":"2.0.0-rc.1\\t"}', "WIRE_STRING"),
    ]
    for label, raw_txt, exp_code in strict_bad_inputs:
        parsed, perr = parse_strict_evidence_bytes(raw_txt)
        if parsed is not None or perr != exp_code:
            print(f"RC1 self-test FAILED: strict parse {label} expected {exp_code}, got ({parsed!r}, {perr!r})", file=sys.stderr)
            return 1

    # DEC-01 / DEC-12 release-config guard self-tests:
    # non-draft status/version, HTTPS non-reserved URL, SealLink >= 1.0.0-draft.26 pinned, 0 open Core rules
    valid_rc1_cfg: dict[str, Any] = {
        "protocol": "Curator",
        "version": "2.0.0-rc.1",
        "status": "rc",
        "spec_base_url": "https://curator.relux.dev/spec/v2",
        "domain_status": "finalized",
        "seallink_pin": {
            "version": "1.0.0-draft.26",
            "status": "pinned",
            "commit": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        },
    }
    rc1_ok_errs = validate_rc1_release_config(valid_rc1_cfg, rules={})
    if rc1_ok_errs:
        print(f"RC1 self-test FAILED: valid rc1 config rejected: {rc1_ok_errs}", file=sys.stderr)
        return 1
    # Verify default rules=None ALWAYS loads live repo rules (and rejects RC1 while CR-WIRE-001 is open)
    live_rules = speclint.load_normative_rules(ROOT)
    live_open_core = [rid for rid, meta in live_rules.items() if meta.get("state") == "open" and meta.get("doc", "").startswith("spec/")]
    if live_open_core and not validate_rc1_release_config(valid_rc1_cfg):
        print(f"RC1 self-test FAILED: validate_rc1_release_config(rules=None) failed to reject open live Core rules {live_open_core}", file=sys.stderr)
        return 1
    dec01_bad_cfgs: list[tuple[str, dict[str, Any], dict[str, dict[str, str]] | None]] = [
        ("rc1_with_draft_status", {**valid_rc1_cfg, "version": "2.0.0-rc.1", "status": "draft"}, {}),
        ("draft_with_rc_status", {**valid_rc1_cfg, "version": "2.0.0-draft.8", "status": "rc"}, {}),
        ("rc_status_with_final_version", {**valid_rc1_cfg, "version": "2.0.0", "status": "rc"}, {}),
        ("final_status_with_rc_version", {**valid_rc1_cfg, "version": "2.0.0-rc.1", "status": "final"}, {}),
        ("rc_zero_version", {**valid_rc1_cfg, "version": "2.0.0-rc.0", "status": "rc"}, {}),
        ("all_zero_40hex_commit", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "commit": "0" * 40}}, {}),
        ("pending_seallink_pin_in_rc1", {**valid_rc1_cfg, "seallink_pin": {"version": "1.0.0-draft.26", "status": "pending-upstream-draft26", "commit": None}}, {}),
        ("old_seallink_draft25_in_rc1", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.25"}}, {}),
        ("old_seallink_draft24_in_rc1", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.24"}}, {}),
        ("seallink_draft25a_bypass", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.25a"}}, {}),
        ("seallink_draft25_nodot_bypass", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft25"}}, {}),
        ("seallink_draft25_rc1_bypass", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.25-rc1"}}, {}),
        ("seallink_draft01a_bypass", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.01a"}}, {}),
        ("placeholder_domain_in_rc1", {**valid_rc1_cfg, "domain_status": "placeholder-pending-oq-001"}, {}),
        ("tbd_domain_status_in_rc1", {**valid_rc1_cfg, "domain_status": "TBD"}, {}),
        ("example_tld_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.example/spec/v2"}, {}),
        ("http_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "http://curator.relux.dev/spec/v2"}, {}),
        ("example_com_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://example.com/spec/v2"}, {}),
        ("sub_example_org_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://spec.example.org/spec/v2"}, {}),
        ("test_tld_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.test/spec/v2"}, {}),
        ("localhost_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://localhost/spec/v2"}, {}),
        ("ip_literal_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://127.0.0.1/spec/v2"}, {}),
        ("shorthand_ip_127_1_url", {**valid_rc1_cfg, "spec_base_url": "https://127.1/spec/v2"}, {}),
        ("octal_ip_url", {**valid_rc1_cfg, "spec_base_url": "https://0177.0.0.1/spec/v2"}, {}),
        ("hex_ip_url", {**valid_rc1_cfg, "spec_base_url": "https://0x7f.0.0.1/spec/v2"}, {}),
        ("port_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.relux.dev:8443/spec/v2"}, {}),
        ("query_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.relux.dev/spec/v2?x=1"}, {}),
        ("fragment_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.relux.dev/spec/v2#frag"}, {}),
        ("cyrillic_homograph_url", {**valid_rc1_cfg, "spec_base_url": "https://cur\u0430tor.dev/spec/v2"}, {}),
        ("local_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.local/spec/v2"}, {}),
        ("internal_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.internal/spec/v2"}, {}),
        ("home_arpa_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.home.arpa/spec/v2"}, {}),
        ("localhost_localdomain_url", {**valid_rc1_cfg, "spec_base_url": "https://localhost.localdomain/spec/v2"}, {}),
        ("open_core_rule_in_rc1", valid_rc1_cfg, {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "open"}}),
        ("spec10_open_core_rule", valid_rc1_cfg, {"CR-WIRE-1000": {"doc": "spec/SPEC-10-future.md", "state": "open"}}),
        ("deferred_core_rule", valid_rc1_cfg, {"CR-WIRE-099": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "deferred"}}),
        ("tbd_core_rule", valid_rc1_cfg, {"CR-WIRE-099": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "tbd"}}),
        ("open_questions_core_row", valid_rc1_cfg, {"CR-WIRE-001": {"doc": "OPEN-QUESTIONS.md", "state": "open"}}),
    ]
    for label, bcfg, brules in dec01_bad_cfgs:
        r_errs = validate_rc1_release_config(bcfg, rules=brules)
        if not r_errs:
            print(f"RC1 self-test FAILED: DEC-01/DEC-12 fail-open on {label}", file=sys.stderr)
            return 1
    if not validate_rc1_release_config(cfg):
        print("RC.1 self-test FAILED: validate_rc1_release_config failed to reject current draft spec-config.json", file=sys.stderr)
        return 1

    # Verify live schema $id parity and negative schema $id mismatch detection (W1.5)
    live_id_errs = verify_schema_ids(ROOT, cfg["spec_base_url"])
    if live_id_errs:
        print(f"RC.1 self-test FAILED: live schema $id check failed: {live_id_errs}", file=sys.stderr)
        return 1
    if not verify_schema_ids(ROOT, "https://wrong.relux.dev/spec/v2"):
        print("RC.1 self-test FAILED: verify_schema_ids failed to reject mismatched spec_base_url", file=sys.stderr)
        return 1

    # Verify load_normative_rules catches SPEC-10 open rule, 4-digit ID, and duplicate decided-then-open in a temp dir
    import tempfile
    with tempfile.TemporaryDirectory(prefix="curator-rc1-rules-") as td_r:
        td_p = Path(td_r)
        (td_p / "spec").mkdir()
        (td_p / "spec" / "SPEC-10-ext.md").write_text(
            "### Rule (`CR-WIRE-1000`, `decided`)\n### Dup (`CR-WIRE-1000`, `open`)\n",
            encoding="utf-8",
        )
        loaded_tmp = speclint.load_normative_rules(td_p)
        if not validate_rc1_release_config(valid_rc1_cfg, rules=loaded_tmp):
            print("RC.1 self-test FAILED: SPEC-10 4-digit duplicate decided-then-open rule not caught", file=sys.stderr)
            return 1

    test_pins: dict[str, dict[str, str]] = {
        "relux-release-pqc": {"alg": "ml-dsa-87", "pubkey": _SELF_TEST_M87_PK},
        "relux-release-ssh": {"alg": "ssh-mldsa44-ed25519", "pubkey": _SELF_TEST_SSH_PK},
    }

    good: dict[str, Any] = {
        "type": "curator-rc1-evidence/2",
        "version": cfg["version"],
        "repo_commit_locator": "00" * 20,
        "normative_tree_sha256": "22" * 32,
        "vectors_tree_sha256": "33" * 32,
        "canonical_ndjson_sha256": "11" * 32,
        "differential_digest_sha256": "aa" * 32,
        "implementations": {
            "go-curator": {
                "status": "pass",
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": ["os_darwin_only"],
            },
            "python-cocoaskills": {
                "status": "pass",
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": [],
            },
        },
        "attestations": [
            {"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig": _SELF_TEST_M87_SIG},
            {"signer_id": "relux-release-ssh", "alg": "ssh-mldsa44-ed25519", "sig": _SELF_TEST_SSH_SIG},
        ],
    }

    # Verify strict parser AND closed Draft 2020-12 schema accept canonical serialization of valid bundle
    parsed_good, parse_err = parse_strict_evidence_bytes(_jcs_bytes(good))
    if parse_err is not None or parsed_good != good:
        print(f"RC1 self-test FAILED: strict parse rejected valid bundle ({parse_err})", file=sys.stderr)
        return 1
    ctx = cv.SpecContext(ROOT)
    rc1_schema_val = cv.jsonschema.Draft202012Validator(
        ctx.schemas["curator-rc1-evidence.schema.json"], registry=ctx.schema_registry
    )
    rc1_schema_errs = list(rc1_schema_val.iter_errors(good))
    if rc1_schema_errs:
        print(f"RC1 self-test FAILED: valid bundle fails curator-rc1-evidence.schema.json: {rc1_schema_errs[0].message}", file=sys.stderr)
        return 1

    class_hashes = {
        "all": "11" * 32,
        "core-store": "44" * 32,
        "core-launch": "55" * 32,
    }

    errs = evaluate_rc1_evidence(
        good,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    if errs:
        print(f"RC1 self-test FAILED on real-PQC valid bundle: {errs}", file=sys.stderr)
        return 1

    dummy_m87 = pqc.b64url_encode(b"\xaa" * 4627)
    bad_cases: list[tuple[str, dict[str, Any], int]] = [
        ("stale_normative_sha", {**good, "normative_tree_sha256": "ff" * 32}, min_diff),
        ("ndjson_mismatch", {**good, "canonical_ndjson_sha256": "ee" * 32}, min_diff),
        ("version_mismatch", {**good, "version": "2.0.0-draft.999"}, min_diff),
        ("null_member", {**good, "extra_null": None}, min_diff),
        (
            "non_required_impl_fail",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "rust-core": {
                        "status": "fail",
                        "conformance_class": "core-launch",
                        "canonical_ndjson_sha256": "55" * 32,
                        "differential_scenarios_passed": min_diff,
                        "crossover_relay_status": "pass",
                        "platform_skips": [],
                    },
                },
            },
            min_diff,
        ),
        (
            "unknown_impl_status",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {**good["implementations"]["go-curator"], "status": "unknown"},
                },
            },
            min_diff,
        ),
        (
            "unregistered_skip_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "platform_skips": ["flaky_ci"]},
                },
            },
            min_diff,
        ),
        (
            "platform_skips_not_list",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "platform_skips": "os_darwin_only"},
                },
            },
            min_diff,
        ),
        (
            "bool_diff_scenarios",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "differential_scenarios_passed": True},
                },
            },
            1,
        ),
        (
            "float_diff_scenarios",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "differential_scenarios_passed": 15.0},
                },
            },
            min_diff,
        ),
        (
            "str_diff_scenarios",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "differential_scenarios_passed": "15"},
                },
            },
            min_diff,
        ),
        (
            "zero_diff_scenarios_even_if_min_zero",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {**good["implementations"]["python-cocoaskills"], "differential_scenarios_passed": 0},
                },
            },
            0,
        ),
        (
            "trailing_newline_diff_digest",
            {**good, "differential_digest_sha256": ("aa" * 32) + "\n"},
            min_diff,
        ),
        (
            "per_class_ndjson_mismatch",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {
                        **good["implementations"]["python-cocoaskills"],
                        "conformance_class": "core-store",
                        "canonical_ndjson_sha256": "11" * 32,  # wrong: should be class_hashes["core-store"] == "44"*32
                    },
                },
            },
            min_diff,
        ),
        (
            "go_curator_core_store_downgrade",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {
                        **good["implementations"]["go-curator"],
                        "conformance_class": "core-store",
                        "canonical_ndjson_sha256": "44" * 32,
                    },
                },
            },
            min_diff,
        ),
        (
            "unknown_conformance_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "python-cocoaskills": {
                        **good["implementations"]["python-cocoaskills"],
                        "conformance_class": "minimal-subset",
                    },
                },
            },
            min_diff,
        ),
        ("single_impl_only", {**good, "implementations": {"go-curator": good["implementations"]["go-curator"]}}, min_diff),
        ("missing_pqc_attestation", {**good, "attestations": [good["attestations"][1]]}, min_diff),
        ("m87_one_bit_flip", {**good, "attestations": [{"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig": _flip_b64url_bit(_SELF_TEST_M87_SIG)}, good["attestations"][1]]}, min_diff),
        ("ssh_one_bit_flip", {**good, "attestations": [good["attestations"][0], {"signer_id": "relux-release-ssh", "alg": "ssh-mldsa44-ed25519", "sig": _flip_b64url_bit(_SELF_TEST_SSH_SIG)}]}, min_diff),
        ("dummy_bytes_m87_sig", {**good, "attestations": [{"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig": dummy_m87}, good["attestations"][1]]}, min_diff),
        ("unpinned_signer_id", {**good, "attestations": [{"signer_id": "rogue-signer", "alg": "ml-dsa-87", "sig": _SELF_TEST_M87_SIG}, good["attestations"][1]]}, min_diff),
        ("non_hex_diff_digest", {**good, "differential_digest_sha256": "zz" * 32}, min_diff),
        ("all_zero_diff_digest", {**good, "differential_digest_sha256": "00" * 32}, min_diff),
        (
            "core_launch_only_zero_optional_coverage",
            {
                **good,
                "implementations": {
                    "go-curator": {
                        **good["implementations"]["go-curator"],
                        "conformance_class": "core-launch",
                        "canonical_ndjson_sha256": "55" * 32,
                    },
                    "python-cocoaskills": {
                        **good["implementations"]["python-cocoaskills"],
                        "conformance_class": "core-store",
                        "canonical_ndjson_sha256": "44" * 32,
                    },
                },
            },
            min_diff,
        ),
        (
            "extra_unsigned_attestation_key",
            {
                **good,
                "attestations": [
                    {**good["attestations"][0], "unsigned_note": "smuggled"},
                    good["attestations"][1],
                ],
            },
            min_diff,
        ),
        ("extra_top_level_evidence_key", {**good, "extra_unverified": "x"}, min_diff),
        (
            "extra_impl_entry_key",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {**good["implementations"]["go-curator"], "extra_flag": True},
                },
            },
            min_diff,
        ),
        ("lf_in_repo_commit_locator", {**good, "repo_commit_locator": ("00" * 20) + "\n"}, min_diff),
        ("missing_repo_commit_locator", {k: v for k, v in good.items() if k != "repo_commit_locator"}, min_diff),
        ("empty_repo_commit_locator", {**good, "repo_commit_locator": ""}, min_diff),
        ("int_repo_commit_locator", {**good, "repo_commit_locator": 12345}, min_diff),
        ("bad_chars_repo_commit_locator", {**good, "repo_commit_locator": "main; rm -rf /"}, min_diff),
        (
            "missing_conformance_class",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {k: v for k, v in good["implementations"]["go-curator"].items() if k != "conformance_class"},
                },
            },
            min_diff,
        ),
    ]
    for name, bad, md in bad_cases:
        berrs = evaluate_rc1_evidence(
            bad,
            expected_version=good["version"],
            expected_normative_sha="22" * 32,
            expected_vectors_sha="33" * 32,
            expected_ndjson_sha="11" * 32,
            expected_ndjson_by_class=class_hashes,
            min_diff_scenarios=md,
            pinned_signers=test_pins,
        )
        if not berrs:
            print(f"RC1 self-test FAILED: fail-open on negative case {name}", file=sys.stderr)
            return 1

    # Verify per-class matching succeeds cleanly when at least one required impl covers "all"
    per_class_bundle = {
        **good,
        "implementations": {
            "go-curator": {
                **good["implementations"]["go-curator"],
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
            },
            "python-cocoaskills": {
                **good["implementations"]["python-cocoaskills"],
                "conformance_class": "core-store",
                "canonical_ndjson_sha256": "44" * 32,
            },
            "rust-core": {
                "status": "pass",
                "conformance_class": "core-store",
                "canonical_ndjson_sha256": "44" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": [],
            },
        },
    }
    pc_errs = evaluate_rc1_evidence(
        per_class_bundle,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    non_sig_errs = [e for e in pc_errs if "cryptographic verification failed" not in e and "missing verified" not in e]
    if non_sig_errs:
        print(f"RC1 self-test FAILED: per-class valid impls produced unexpected errors: {non_sig_errs}", file=sys.stderr)
        return 1

    if not evaluate_rc1_evidence(
        good,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=None,
    ):
        print("RC1 self-test FAILED: fail-open when pinned_signers is omitted", file=sys.stderr)
        return 1

    print(
        f"verify_rc1_gate --self-test OK: 1 real-crypto (ML-DSA-87 + ssh-mldsa44-ed25519) admit + "
        f"{len(strict_bad_inputs)} strict-JSON refusals + {len(bad_cases) + 1} fail-closed refusals verified "
        f"(live normative={live_norm[:16]}..., probe ndjson={live_ndjson[:16]}...)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Curator v2 Fail-Closed RC1 Evidence Gate")
    parser.add_argument("--evidence", type=Path, help="Path to RC1 evidence JSON file")
    parser.add_argument("--pinned-signers", type=Path, help="Path to JSON mapping {signer_id: {alg, pubkey}} (required with --evidence)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in real-PQC admit + fail-closed self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.evidence:
        print("ERROR: specify --evidence <path> --pinned-signers <path> or --self-test", file=sys.stderr)
        return 2
    if not args.pinned_signers:
        print("RC1 REFUSE: --pinned-signers <path> is required (fail-closed)", file=sys.stderr)
        return 1

    cfg = json.loads((ROOT / "spec-config.json").read_text(encoding="utf-8"))
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))

    # DEC-01 / W1.5: non-self-test RC.1 gate MUST refuse draft status, unpinned/all-zero SealLink commit,
    # speclint failures, schema $id drift, and Draft 2020-12 curator-rc1-evidence.schema.json violations!
    cfg_errs = validate_rc1_release_config(cfg)
    if cfg_errs:
        for e in cfg_errs:
            print(f"RC.1 REFUSE: {e}", file=sys.stderr)
        return 1

    id_errs = verify_schema_ids(ROOT, cfg.get("spec_base_url", ""))
    if id_errs:
        for e in id_errs:
            print(f"RC.1 REFUSE: {e}", file=sys.stderr)
        return 1

    if speclint.lint() != 0:
        print("RC.1 REFUSE: tools/speclint.py lint failed", file=sys.stderr)
        return 1

    evidence, ev_err = parse_strict_evidence_bytes(args.evidence.read_bytes())
    if ev_err is not None or evidence is None:
        print(f"RC.1 REFUSE: evidence fails strict SPEC-01 JSON parsing ({ev_err})", file=sys.stderr)
        return 1

    ctx = cv.SpecContext(ROOT)
    rc1_schema_val = cv.jsonschema.Draft202012Validator(
        ctx.schemas["curator-rc1-evidence.schema.json"], registry=ctx.schema_registry
    )
    schema_errs = sorted(rc1_schema_val.iter_errors(evidence), key=lambda e: list(e.path))
    if schema_errs:
        for se in schema_errs:
            print(f"RC.1 REFUSE: curator-rc1-evidence.schema.json violation: {se.message}", file=sys.stderr)
        return 1

    pinned, pin_err = cv._parse_strict_json(args.pinned_signers.read_bytes(), forbid_null=True)
    if pin_err is not None or pinned is None:
        print(f"RC.1 REFUSE: pinned-signers fails strict SPEC-01 JSON parsing ({pin_err})", file=sys.stderr)
        return 1

    expected_ndjson_all = compute_canonical_ndjson_sha256(ROOT)
    expected_ndjson_by_class = {
        "all": expected_ndjson_all,
        "core-store": compute_canonical_ndjson_sha256(ROOT, "core-store"),
        "core-launch": compute_canonical_ndjson_sha256(ROOT, "core-launch"),
    }
    raw_min_diff = floor.get("floors", {}).get("min_differential_scenarios", 15)
    min_diff = max(1, raw_min_diff) if type(raw_min_diff) is int else 15

    errs = evaluate_rc1_evidence(
        evidence,
        expected_version=cfg["version"],
        expected_normative_sha=speclint.compute_normative_tree_sha256(cfg),
        expected_vectors_sha=compute_vectors_tree_sha256(ROOT),
        expected_ndjson_sha=expected_ndjson_all,
        expected_ndjson_by_class=expected_ndjson_by_class,
        min_diff_scenarios=min_diff,
        pinned_signers=pinned,
    )
    if errs:
        for e in errs:
            print(f"RC.1 REFUSE: {e}", file=sys.stderr)
        return 1
    print("verify_rc1_gate OK: RC.1 evidence cryptographically admitted")
    return 0


if __name__ == "__main__":
    sys.exit(main())

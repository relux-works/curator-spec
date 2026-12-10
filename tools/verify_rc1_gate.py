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

CLOSED_SKIP_CLASSES = frozenset({"os_darwin_only", "os_windows_only", "hardware_fido_absent"})
VALID_IMPL_CLASSES = frozenset({"all", "core-store", "core-launch"})
SAFE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9_-])?\Z")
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

# Real cryptographic KATs signed with OpenSSL 3.5.5 (ML-DSA-87, ctx="curator-v2:ml-dsa-87")
# and OpenSSL 3.5.5 / OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") for 2.0.0-draft.9 --self-test.
_SELF_TEST_M87_PK = 'tGLIy1vlHWQdgTNXeqU_jyTLIElb5emCT-936bcx84fW-MNM6jacpKM1qrmyBpwUr3Vy3hZa86PcOAzDen-TGXdOOPFYUQuhhaR8yhcFFtuUX12fGIeb_YbA5fZb2mvqtXLwlRTVw5V1D0_PezoB7bjvq2_LiL7tcrUtGG1yar_rM6IJJQpDvqrcDfgC_4CQq7qp4LVWARJiSXKgJ0y6jF0K_czk86YRnGeLZbV5deRZ1I2al71CJQCv1b1IIZ8-eSgI4pT9UHe1FXXPOrbPMeaGVYAkahG7BZoAnUwwvmPNsDwL0Ja4hed2z8hrgO--8_bzXZ0TDfCxU3-pNp9qOasa5NGE5g2lzUD5Xpequ1wa7GLltsuo-7kBwgGpFd_0B4ukX8tQAZrGXwjEV4wdaGAet_asMRCyAxoq5GtrE8BLivZcShFXPSu4TelPXoYJ29GZ5PfGotolXINBiX3T94d7mI4m8Jh2ghz2MH8uoZACU_8kAht2c9wFYrxV7rPv-E_HzjKyTRnutNpP1kQq2svoIZYnEKmrpd-echN7UCyNze-fdlcgIy6RiS8s8JRN4irqOFUFzvJysrqz9uDh05_ACGsq-IflL5H-oq593b7CYX5Wei1WS4mf1mgUluB6QHxtkXlf5GAv_Gx5mAe1dt9Rjy9hs6cHFR_sIunA2xqQq1HsKa73AypQkVLAXOe6RYcY7x5ppu3xb5ntbctPgetCUPYo6v5wDgXJ-7K6RoJvchWgLqUBUImLgxka-al3ebj2s1-j4kkRy6Ej6act_HaOk5LlrkrEvwLMaJfT0hay5dlfXk7jQ0gtRwjr2fisu3j71kngobMlhv8Za1fQM0OX4CGkCsJot3yeaiznRnojl1Km-KhkmU23ENHQd5GhN0gNESOTYWEIlIxXfTqEQSpsqOVKdEGse5k7mb1edTAyuz4QJ9bOEBHCuIscIP0PJWUEsPy0WL44us-MAK8rDD6Eg49j9P7rxs_F6FgrmCliz5zTzLamAw4UDnN66wXn89_prlwZcanRAnqezRu-uUnsadF2AhUX_8CjNmdVaaX-FtIoru2ro001mktt5laGr13JddAeGHoPJ07mMUTg3AJC1j0WjS5QV3TZPbmnLXK-UhGcVHWkItkNBvXPQy2108mIo5A9VT2Q1J7U5_9lPkrAclNqbC3NttVuMWXPfHCTwRIm6_KVtbNaBtj2a130lKu701T1Ujs3d4H6eX2ZTlX4SmXXQdGhFPjB7l4xthKnmrdUtpq-ef_uHy620JhAIeB1RSzfIdxc5rKCl7C6xhEPEres48B0Isp_ssBDYgskrJhFoDsHSxVZo_r4CdDIcsWEE497vDQqRR8y2VJySZR15-0LrJidMOPlCZKn7tV95OqgdcRumOxsLIvPW1RCd3QVN9RA-0IC7wT-rMsBXvzUM2SiEHGqrC9Bz8RA6koQkRWTvmaGm_XS18s1Q2BLlGaHbJvcSFw9K2YBlUlMUi7tFiDm2CQ1KOKh_eb5PR043J5LIXB0RwQFrPFfX1cFawN56oMmV-vyjlBvReik_bdiU8IBlhIYVGznj8_gbedq0iGYwguYUCnq1BKMVuz0V2GBMhW0NUOAEfPserPfGqHjOrb_jmRFVmEvBCNZcNnlSU8-ogKIC515AYh2zoQgIMi92WF44nJTjUTpfD99EnLCJrM7vtoUrIjypeBaHsWJimlAIVIITnxazWx3jfpCb7gZLwqz1mMeob-LDfy6SdjUKufhW5o9woktB9cXEbSrKPRvzIgsYeD-irVeYdG68hRAzwwmBMjFhomzXpcdGv8_nXWZAYuMtFMn2EbU2RvNKKHcQyjbjoEwxk9zqnyniZoB5IpIxEfWexZ2_hENm0DFLOxslfPa7gENuxRFB337_K-8GjjKeGCS5-bmcr_pkwdgekULYv5uunyYKu2S41QZqOpAt-t6p5XZgpoyN31pC_uwZhUfJ-W0ZrUqDq7nF5PCU4tpgExfv7q9UVeHAyv8R20zFci0wqd0WK0O75qY66vsHRI2Pb25ddJosTjEIyC9MTb7dU_Bw0htg-TfBw6hYC05kcKzErAu-67RNxwy8UJJgeRsszO6wCNvdByE9m6r68AwbOYFtwT4-vJtyfQlqSkOd3Nb1z6ClbKBCdDSvtTFlQz7Wh3DUYw6E8msUYmuDlpcdc1SA2DPWbxfrw5OGJviHFXRSpjt6OMHcAJxyt639-jY41B2ddwFT4-tqPvJXKmopclyKATOLAbvQrf5yQhJbgdp-VqVZctTAKOR8AXofDtJ2dfD98qDTw87136flEtGJKuC6RATiXpTu9b0vXL3aj4tiUIQ7AT4NMsBqUkPFIB7mXRkgIZLcJLOKN3edwIttJ6H0yvWM9r6FXB_7fgwhMH-OHlQ4n65C3-BnSdLSuh285gtitT9YQql1u-INhCbE66P7zkjN3Zma-iXJ-41-djqMRzkZnLRyIpFfW9Gy1Mh_UT8wCE6Nc5fajmhK4Pr106tc5Y4h99fwesJbKPtZssBWzcJsFvw_NmrOIBEJieI-fs2OiI_t6iZlrx4fXXlA3oi0t_didvkQFBGP4MgRd5srHCsTKneRWgIVQuRR_URiTWE0OHz9F1X-U4UbBEiW6tt6X0xJMWTYqyfzMhhZ6iPKi0DvcgaLD3h8eIbhq0FHpzwTKILvs666hikL2jLHABeTmEQeyc-h_WNqbQ969_o63ETwf2a6ddhb-LrPXk-ZmviSaQiaK9HKucELTRP0TRf17XjHxjxCxQFs8FDrqQMlXUadyOSsP10o2Xwsum5K7oqO3rbSbFuoQAz8nE3_WwZju-8esICsvTTuQAkqotDkd7_Wti3hHI1IbW1aOIH7IVq5CTgZh6w98Oht-982h30IT3jKEN3TwsBuPTd0ps_HP3MiMg85Gl9uUA1CHbAz3QiW0Tzib-DdLY7rN5DXLndRl4EY6RHWXwZLeX4qnGqH28sPwo0D2vFBS9Fde79HlosfAMCTmceB8kXulwClHodSoGGZc3cCpDrBr-66tR2-tWOab-0lSwzHMQaDFHJ661990COaBPyTRt9hwqXqLC_qZ5MGDi-gCH-pAlkUu2lKaCZLTcEdP6hCke68oV6-ZHo1cXdlVoAIgRIf8AJOjpQeW4-jq0xu-q19U1ZIYP8CXPW5ryjxoGbSG7UU0dJkwOr1nUJQoeZZ7pKWUWHyiLmpWS07uPjCP8hM6JgvVN1w4c_3a_3lqIFXs2wKlEDzs8PyJTX362ZO3EcOY13PQOMBAbWQSpjE8Bbq-SS5_SC7sO4McgaavsDfzkrGzK6oI7rWEH6PNUPCOapMKXvRWrv5dLMYuib9swIF47OaxkkONnG-MusF2sq0RTrBoz9257Xc-gn-XabI16S9eyGhU-wscUt8AMvOMuVui533GZr72dD98GVPK50T9ob1dcmAANIsLA1-LfG'
_SELF_TEST_M87_SIG = '_OEff9ctRVIizFQf77VpTRxdG09naY-plULvQvOCyDKFUbrAPLAHkguew_WwpX7Z5Coyo62jUDwZ5ylWeIy7MxCUNdu6qHrvovTejZUDjDdYn3GtueiyX11t42gpi6oubPf1booehm5wXOKCcoS0yjidhTuTAXVKAisLeKeQS4_wR2a94QtTdw1hhfVgjSgBmKopVXRVKlcab_Evvg5po2INC2JSL_PXEnYoB4RVMkStLHePBfKAMSSlzV_AAVUrJdn6mDma9Nov5jsNKIZN-IqXQ9WSaKW448fKxW_M83ee6TZkdRV-y1O2615ngx9WBb3FLBZ-77kb9a_nxOcMesRxeaqWGPdXwz2X4mdIxEftzZWmJU4qoHXLdJgHOslFBb9jQR1ksoJpWmeclOaTH4Ft3lWc7ex40r02III2rOeW2369wy2U4ikcCYfyrq3dSsSbqKRlkLlZ5BelMaGHLSaXiPXB3wOdbl728QM5V8CFBDoQ3_8OchnfYIRWpIa7e43QFal20vGSc0MWD_D7iQ-VVLKpRpB-uOVYGlPCOw4efIOzmerriFq1r1u5B0yiXig4V1Fi4njA4M_vq_rUJLdtruPpoIJb52QVgDWNKLwmY4kZpaZEgqS7QuzTn8AjM7nmPSVwytQFkXBIuVFg8O10TC8PzpxgMIZs5TED7VfdNDMohRGB2uIP4yegI1lE2brSsJ88vBcFDc8ZkQ9obkTFkRuDsTyapA-dIO6IdFGNzb3sGu8jyNbnBcm54YPV7lvRQznJMAASPcsj1ElCLCp032RuOiwtEPBsiVBnoutE4qo15CNciJETLlJlM7Ez4U_hGU47ZmyiL9Tj4tgXKx_sO9K3L6-7aXUhZzwXQ0fR0CnN5FFnkjxIxtepIzIl9sirirXFERvn4C5T0Wxm83wPwZInobpNaeIz1MPizg9VUu8KggmtyWeAiDXCgzHzNBgjSUCkiunX8WtAuulm1U777mf_2IAqB94cfwYYQ61PaCXMkd3Th8ZDLiknDJGk5uqH7FWqycXTk_ETPhrgfocHiazGlsRl9LdvrF8RvzdO8_CX4uWIdDI9CV1R82nuQ5ApQnzzdOvViwUpVRrg2ogZiFY7jHRgAn4MPlHkbBzWDqsJ2PuvRuTmrxrx01Nt3bYE-Dc4oSTsDgJNL8DaOg70RFaQEI6ldmKeZWe9lfo5QDx_Ty6LdkjNB7ZCKzaptErE18sxQOhE6dUfBgxQq3E3MxEcbBqpih3a1jhipBsT0BJdEKIwM4GEHwIY_31Klsysg01hjbZ_2vdjtJm7hVKTZN3geah43CVEzDm-wOUIz58pR-8xBYIZECWoZAkwzoIT5d4uRivf5V4vHLBU8v3ZR_czGHueX9KhSIbU9te0sjqnG_UAS3Xy7CTtw1S8EqdiptVQt0fA7YMYrexnMiBp4DQC9scE5vJXVaZKTo1v2AoUE9A_04OMh-lVZwpTzwU4cSaIf-FzRW0cGdcIVTZd4qXvejhTmHRa_C9paRD8OBX3WPi4mbRtIq9Z2_Me7b-jSc8oqImVzxtJE5u-rlEXdouy7jwebk77njBPkmQfBaEfS7lAqR8dndKfeKWJA5WeClawzwTJWQpX1OX3hcU6JoWaHWNkuEXnxp9dgw2zK0-rIM3BwvQfgwiwqrvA9wKoIxCWV6nKHb6aySnqnjr2xL1PFXGyJDI4T0jefXiK4zSdaGZCUuUWGcctW0odoKveU5StI8BqD6Zmub9ZdYSxp31xP3nXtHGvh7GygPUXozqzXv2K_eelQR8vIvQzNAqxM0IZy43Fa15F-OBB6bN05uu1YvzN07qkBYFDuGJtd3jdus6Cgy_zuC45tND9_sexHT_GptnxBkLvS4X3GuqIgDono-wmYa99e7B0P2EDT-b6lmS2cGJY1KqUvIaJeKCK7FT8JFgJQAsnIR4x_gkwd0Dcj6oVaJbyRG91u9nIreiKvhZFNyicqevTWW7J417-m7wxjc5dX_FoI9vchrz47wRAYAGlmpR8a5AJMXw1CIm5KvzsTIlNyHabE-r3idB3Gnybl7Ct-aT_-5j_25JKohLZftPqg-Dh1YvO7pfXNZVD6crhOlW0gNnpo955-UvNW-KFaM98wmVgwff8YHAP7j8UN4TO4IYBLoLZIyCbUYQQHeMvRg9xFT1thCKsVsKx3nUy_-ZU4SUE9Z-u6-ZTluDwb4tZFxkO1wP_rvgCpi5hP7GXfqDqRp6tJJALNuWch7ANF_kmmdzLnv6GwQ76ktZA_5AXmAYBsykDUtTl-WAedb_wEIJeb61bfMGNHDugiM4B01wZ_pOuGb4PckAtksR1aLICHWdVE01fAC4dcpYafjhsnMARrQ-J6sWnQ9621hQbwe3RICuhKj3IIGNLghRAXcRYKZKZsY3xaeiyT2dfa36gJIH64o1HQI2m67TAu9yHrkCuin17hztVpUu5PkLT2VS45WhrLbLR3-0bA84CLZby82vJs2-DdWgiljftB3853LHBLYdqQgpWmYvoTzeEoM7Tmx9fkenq2vrHS5ft_LvpRFqR8PZfhZkJPIuQk-eIkZkvUg5B-5vled0-za4jvaFy1eaeRI9Nf6s2wd7CVyGAJwqkqj8uPP5e_Pkqzvf_t5bPfvKWQjp0ESSeyBdu6AVS_M2EQedtVhcg7AM6hoaOkc4KivVka7dymk4czXEBc5btncDXQ0bwpB3O9nI0H0jEHL3YnUH_jX-SR5H4CYPtZMp9qPqXysi2Cz-EGCpSf26NtjfG0a1s3DIFgy-bBiMrW1Oi_GbRYvmEaXHhw6lfqhFHYCp5ROZ3Oux4REPkiO1FpbKGErMv9lHh5V2i5QER7wE3VRayBhRRa-RYjPpqayL1nBAfafqH8-2MGju6b8gc7VPl5_XywD84pj9Rr-yf1atJGLug95dHTifXXQuG7kcQyZwBCbiToFAtzMkCg70169mVfmaUj5HMx7dJR5ou8Bq4ChE8z0mFWtxczweYLzpQwPH3eCWORj1_SYX7gV1RmCi2_nNnIG4lRPRlRWgoe5qUT-Y6LiZAe-EvoDsaV5orp12pyQ5JayNG18meV4PI-Cz2CdJ4EY6dFCvCoB7D2saB4hm68tbjif9V1XVQl--SgbUUxpkm5fjtC6ReyoxK1gBbFIFTbtoxaTR0Rr1eTV3i89tkonzVSElyAFY9PRFS98sxZFyUpsyMBBsh6UGg7GMAUBEn_sfpqmOvnXN4PqOvQCbSzNh80hp9WIsw4hu_KnSHZr2PbK95wGSLC7OHRfco_DAiYAIOaRJKQyVe_FxTkYc2X8Op4RJIaQw586unMGux8wtZ49aGfKyaZFjV6kBgVCnV-Tu8sZZo6xG6LjABlwOMzk9NPtQxxCeGiVp4y9hUVV3DxdLAclbMRnlhvbY37PjiVOmGMSd7trEvFlrlmAA1mXSc0YuuK20oiQacJkHgHLb3MkBSuPSv--O5x5KVH1OEgLhBX50RPw057_UkTujC_SSBJihvZDp3SmEdRCvSXdmUlUF5jxpgOszfxWVxoAz1YRsZkc0d3aaDxaWkJ2McVogLB2zCotRAwjwDskzTsj_Z7cEaAmUfM3FT_r3Wlehv_Pfi87943GzA87ic1qePYFecjnvrxjr9JqcZaw8mnZR-aCc5BsqsQ9Sf9LrkC1Og9T0bIwZTUvDA9h8eiaclgs-GTwqH6Nv3kGMk7tRUyzqUO_mHoeBsZ1GGloajkRiNcTEhV3BtKlfGArj2XimmLN0cS9nLmsoB-n84uKub9OBlVnrmvITNRh3v0gqI5VAoqvQGjIFrY2toCS0_ca5LA85ATI6yQlDPx-kfq4siS2aYjYX6H0jX7J1avoDQTZGUzi3DTcl-XaOMnWhM3z04S8AMAbcyCiCsgqgmTf5Oy5ubAv4QaEomBJAFYn5onGFKcdzNfcBskQQhjjOebTImflwIuF3V7uf32t_xM_5b6jhG08s9wLXu6_6opU78NbDzx1CmDvAiHhYjDF_tgNHhgLj3t-PXkS1ix4FB-ac10ntrYWP6ylAF9QiIF048fpD6nAb888B8nBSPfyqBDz0tEASk5ibMpk-n4rbexxUkelB_YgaCUxrO1jPtErf0W8h7gvR5-127X_P8-86rZpm63IM63uuPAKb6ZBjVmhIIxKpXi1Bxo5zn0Opew1nJyFCMxcrwTa6cDvqCMM02UK-jboWKRK0IkAsVYEemZo9HCKS-0iufMoKnguJFWrGidJbV-Y_jgFk95cMzeKqWJKa13jgxrDBTyU3Ya4SA9ta6DqALg_Qi_1W-iWFOz9NhfAfLZfk0veYZW5fgNrLPE9mQN85HB2IvM2po0zGLsZQ_qkCzXCFmoCfyfLWTx2f3QcC8fkfgma3s5rsbQL47R_fA02NTgG9yNqFO-rSzsKLYi_dKs9w7jgKsExi2GvBtGIKVr4lWzzmD9wlYA0qqwl83jMY9UMCD1aL6ACCZgGDyPVlagrXbBfKrDjCnaTByhYyYeWw5a0Ib8YvzvFm8woTNbxE8gKvErsdV1xh471LIUv51Ky8sciiESj_4bDabQiWt4Nt8n4SF86Jq8ID6Ce8GxmlqpMj7uImBnaTeLqcFaRAM4mUbY7hnVLscBKAqKusKxXbbFZum5CgXH--ybG4UnLskuMIGo68V-bkAo3VAKUqZWlFo-PgTYnVnLJ-6p1KYZmn0Oy-CJViSFchuoRRJaUFKwv92UDEuDjRBGAvpv-xKotUqlCcBmPnaJMM2kd5z_7DG79ion3bUcAYYZpQ88-NO8xGJAJwgcG4ClGGQULai0aa9XPsY53Sgjq84BAHc6PKQbUxJUcS0VkwD9yQtqwqkgVIScksaA87zyn7UY3Fa8YhcessnA5-0-CZVYEWOKlxOtDJ8_MQ0QwHlebDdDBum_hrHCnvlnXnUSOPQRPyEQ8jmyil5WRZcZUBAK5Q2Q38Wjjam0OAiJTSkuHUvX7tBn_0W4AjchTe9gSLvXBx86ulP-bfqT2VCUEmUxM6vy7nY2EIN6rSbckrQIvxxa11BZAe0Ma6usyGJ0CI3J3LmzogIwgEv8UFntpqunvvas4WBUs2uKXhfO7U6YmgbJZE8IgusPyxW1nNH-pezH4UiO_bVRJvm84XFL4lv6p6BdDDgBtInb3fPYY5jWAtk8JLMT4aShrnP5VEGErUbJUaHgSufMg1rZ0EAOsiHdXo5IX3Z3mwNnAyLX2GOybBuCyqaJ7CB-Wyu_8FQXekdV2O-tm98OEcMJxT4d_HzLu_cIyHyU9iVsJO7qpU7BbLALLPX4P5E3EVJS0uwYwVmvIbls6mqaO3VXNCCkQaeZS9MUtRbTr3mwOkrsIBzyHWHJOKKiEERUd-EJ91qQxi1j0fUmglQm-7h7e-EW4Am5zHO2m7GGwi-Edvpz-s4hFro6dBzNeGQKSmrhse0IRuHbEui3xL5j3ngeeEVY3VzUeGTDAT_KUafXRKLiQ2F1jXPbsOejS_Gn-Kns14EDHcFnE_lXTqttKzQUxRKMYV5-uM8xY2k4R5UvAFqEymMYMu3XWoKJtB0wLgdZB97dXg4ws9j_o27SemY2Dpb3hEfxl4Oh479dNfxCHOIgjdMLFHX1LcRR3et7Yi51vA9kmHkcxp41kvnXHzFZzzvlTKeHGAFNYlEoSwOcbvxiMGJ1jAIdR9HSKio1YyEk61DM6r2sQSSfhtk4uDBfXzIHu9VZiO7kJSz7NeCTK5kucD9zhP1P_r16hOTt2Iwn6FEXzoCXKnO0NpNzXtSlprqovwVNI53oIBnDR76X40Nrznf7SuCsKMM7FusNPNteE8v4Bop2IBvuaqOOdOnaPDN9-qgByxP1JC5zFfQgy2RIJppeXbVQTV8GEeG-yToOk6S8I0NvBo1h0pdIhrGsMOasYrcW46_FeiEsZVdxVrxTrutome67zYCXSO5Aww1BCsKzAmA_B8byvraYGpk4kGaYzdiFaEH-BVvQ0pzegckClY6Bi5Q-V6Z1_fh1IDfhvUxB7Mef6iRZ2dIuJA43Mkj0dESQInVdbTNE1mRwaQbzqJJh4gITogGESRBlv9TjJSd3vcFN0ZJc3qB6_UXI1-AlZrxLS5NhJO4w87v9gAVNTxedH6Dhtj3HyhBRIuXmaeySl1hg6vU6_IAAAAAAAAAAAAGDBUcJjE6Qg'
_SELF_TEST_SSH_PK = 'XMou-lcXYSaRZ3Pb2RlRWtPsB40sdPWuSt93ZFXe045UxgI5ZNbW3cP7FUDaIqIduhvFzcB1r_C2VCxMaJxCAdEs4J_hz-aiMUu1rIWRHu794BCiECTH2_ogXXYcuOmo0HCNxScEBZlWgXQexoHhj4CaCSV_58gFm9UPPtLsajdEV819Z2K_z4iiK3lBp1zIlPwu_Yuah8qp0yFrYRYv9fixSpiKTIkx5_pY0E6CakBD6UcNHYsCVxpPnVPcdFBT3tRAdEmj8bFnS3AYHcfvFxN8k51327f_CfMy0guLxzw9z6YKIGkHUDliVzKDxZHEHuJoy1ghJrToUuV65vzUveDcO8rrAzHX9r0yazx30vrg9K14jQ_SHhv9fYDOZPbzA954ygrKLs8q5aPqIWT0ZagawOuY1OdIV5wxMYRTjs-p30zOvfCt_h9JaUoNbGQGYyxMW3wNOOLLmFnQxvzs9WE671hXDVPNxdbSZjxgHaEykexpkg0t96rvBEo7icGBSD0eyPKHBhwAPZdwpN04ey6oT-iE6S1On3LhGhIWzr8qIjfgTDrVEGltqMi-dDOE5FjicmlxxTPYNcLj8KtRzVQsHUcPv8fkYFsMp9_1Ga2MI65Sftig6nFRbxo_D9IK4vgEF_igDUqS0R8my-ziYPHEwN2tlKLHaUxGfLa3OApbuX0eD4dUKA-iLI4RYnt1mC7lzsmUqwUtTjNLkRmRqMz63QNkAaokGIioyMd-t1GOpQaGdlt61AgZprOkLaS09Eh76wNHZ-1bbsaBeyb7Jfy6LyKXwGNs43uo5fw6dPqfCFAsouZrLxO0xQcWJ01zXP3BGgf0C6uqRuXWUHpAwMsT_MnZezpy7xv7sk4o3qQexNjco5IG7fHJMY29LISpQmqdh8xthFHwS6tR7n3T6T7ESLaidGyScp_SdvFNl6695gggGeeINmzS1NYKkfARYTLBZkduAlKlbZh49T0Z0IS16e3vxTb4HamRsbt0FdhUli1Qqhgme256Qn6N6b9d1PUM_gfu9q17kL_5hYNwiHU7wgr0UsqV4A5t5dEigxP-CaUqm3bxaZbNpYolTCjKCEk2meAftZSyJnyiQxxjlSpB1NtdnFLjrJR3b0u9adQnQfw4hYVqm0QZT4Qp8lGTU4fsRwxSi-UKHurxiRva8xiU0Hq3t17YB-qAcVS7oOT7yXewIs0Lvpc4tfo5WczNnbSG8Apdm2y11u3lSk7VaFlOZStbQC97Xwx73SxPEkyjWFw4N0BT9VmV0iVy3tPDx26XpfjVV1Xizc6shwEIB2a5R-hMsRlQhjC2wStw3hag5vSWvf1a93Q5wcrhPd_t7WgW-ZjjtenpK7niZxaZWebCzCXIu73ckEAMx8I8TOzPFJ1n40TgZdzXyCEe0gM-dQRuC7vascwOkq4vnqQADnPSrJvNwsUbGz5HUssER5gmEjh_Z0TM59arCO25AM0-Bq3wmRKh3KbyBDmFFqb4Cf2yCVgweglSIeJdjDlxV3RIg9Gc_i2JO_-NbK2kCrWVD5-y4_K47hSfd3hYWs6Qte0ru5roIMcfhhiJ2HleWZa8CrsuovZC7vOP4gIgB7qS07wrlQf9nmgTJ0J1Lum8kzHnvVh5Xov7hZ5NOKwvbK713vu0X-Wv4NccSTCZzVsp8f1J92hbP1PlDeG7c7932TNU5YvlwVYMggYUpP98QxFgN4Z8IfUNkal0P8OVpV8WqdVfB99hTcXGAvRujqNx-xWQGbhvrnTu_LL5UKlr9yPX3_4LY-SX6dqRQ3TNHz1S'
_SELF_TEST_SSH_SIG = 'owRdU4I3zb2gw7i66SLhN3fMo_KVz1PeeId3t_fT7bx95hM5AHH3N4yI3D8pCnKRQKDOsil5LG18O-ArjrHhESnvM2vNs11l6JOdXqRlAcD2T5IGuzeGwpy34rZ8WShsl8F_NPZvq4-pOwlt1dzBhkBZXlSgVfWH45cvKJTg_50UWLrCwYnZY-QRfDinX6Zh6EJed8zQsh-V2CUImFs8XUYUgYHD6df6NwYm1XCTnVzeyBBldE1PxsevaHyJKrLHDpHD12GyPlidyt1PrMI325_L8km82F95dH2gaf67N_Kaxt7aig9P3gO56yTUiLVI64ohhaHrBFNE_wzLuyA5HrgU9THW7gEPqaRoivvwoIsHaGmaj5pAKQmVo6o2qOiocLBhypf_d9r2cXcJNKBaBXmVFx5wFO4gyBKtmlqbgEQe7d4K30Ywsu2K8VAQgsQZbjYkma6GtCNVqcDeYbpKWSLC381IgxrTWxE6RaeO3PpnFxAW7EbDgI6JVDlSrGxMbyMtQOMfvlhdoK559BS5TwIhG0cPlNc5TUB7ePKVYaoWEjEtpWe1V7ZxBD2TrK9OZNwGGHj0P-64qVBvf2v09dkauLWAFWogpE770WkNicb928gkBSMyIqHB79uMfMi2bdXwGR-o6IScHNfEM5UQuwjbAkgNdC8y9-2MNcsHBSavwUsgvZbNjw1yu4o0Npg3VGdTjVHJ_C4rP2wd5L4QBBvPL_CiZ4OdIt5vGGgB0FQHXbg4LlQ8QwlZqqt5gVInRQmAn9x50Sy9SPxcGx21L6seYM_ZeYV4bhBPzV8JQBXdzWoEslfEONUvkk6bUiq6LFTC861xhD-ISNtciNNk8iVXK1HT9ITypWC5pOko7W5lPFqwkz9EXECm6h1gziVBosg3zReYwRTzMraeCAEeuh0NBWGs7seEMg4l5LNUL1UOU0RaQ_5GBLqSHLw--URwWphd21N2on2tOeTMXS9f4MwNZgmSgL9DhLzFISUVzav4jcr0q7R8bc3VjJwyzuHdWNI8lHmMaCX91sTq4g7_Qa0R0AohM0lWYMZfnIJEPWuLtAS92lx27aas7xsEN3rN50HczyJeUOTSMVMfN7M1cogl1bojuWZqCH4050CRi3G-SM2k0CqkM-5RT6qxgdyZe_-nKKBXuAmLr9783LekgHxZkbX-dPBZQ0ERD114ubtwGSxXYjE8aThdji0yd9uSnRYJm0TebmmzVBQ-OY1ZwY4wOdqZ03dP8uxBSOvDCtwRK8ICFAFKmHvbs3tXEE5X3-i3RPWXKOMkDl1OjMC89E79r0x8bVvMfGwu2Dl1WWx7xQIjt4f6dzLHHVJ_g06rQdt2yo9fzb9QNRYmYSTMUMndXKqLwh0w8VB2fnPVyz9dVNPkWcqWiO_ncoEKNrRWC4SiJC1njzhEU8reEHNqD7395PdupYsZOvuvOz9gV8jW_2U0POnJYHPVUfJ9HT77WlzLupK0wAODviwE14-yyl4eP6IxAU6AuiKnGfnCdnxkdYu0CHvtCwgnCKRQAVXmzfo09mK19OpZ2BvOMN0KSsRQZY8OCCnyGSttkTwISpft2ZuRWfs6koxYCLOx8-aOR2Wr8_5k4Bu51LZM58vdsz6lIhKG39Tq6rrIsL_Dl_e3AbqD6yHy6WmJJ_J127T47CbO0XUjKLXmDLre2IJ6FBvt9g_TlyiPWtBfypZeCCqWGNfW9F_rxJai5qbVKOaDDnNCXHKPnDYSlLGfGyPiG1Wg14HqHuy2kKhr2zG0DdANe5B9j0gH5JFBHVMD-GiWoEiqnAEzMuTTZqzclA_xjdFsjAzgaT2eKxAnZAgHdBN18K6suSCbugJxCC8vOM7zofwrvS4fZ4mtax0mp8n_DDP88VOjaeE1K24yY6wY4uJbZncWbFkvJneOHFkNKxnjNTfnBuz9CESynwDGfMkGc7Gtzok2NaZjxaUxzCmKHltDRE5JjC5OTOb2Bd11bZhh0bCKohzCXJ05P2EnOnN0vyAAAl3D5T-OJm3tQs2rq3yM9JNVvJ3lGWIxLam1TP8xOd0pBIS_vOJgWlQ6HKLaZBdZ9oHfckXVLKV7LbVRW5XysX18mxWVLpXiKfAjvP1m4IcsXkI7-odIq_4Gi20AFnLQ8o0I8dmjlvRyuGuX8y_QkS_mJ1Yrqlm5p2KLNRx0olMPeS28b0cQOld9UjJHK2F8vqAd5r3X_91hU_m7T8L5FquvUdu5qG0gemUp-PsjPDXWNfnz7ciYrDV1JOaKFfXZBWpLjEyndM8bXbkF9giKi0hDSvCG0XtK-ecSLqd3gACuqqd_znEH5flXQk5BBNH7konEGPGN4Dny3oCrRlWJ0N1n0WstIlB-zcXIyAB2GXJkHMXFpdx6rdF2IhPv4f9YLx_kcTK8DTnT6GLt4L5IfQg4-q-CVqPqDQcNpDxG4Y77EPHqDP-R84KZkqhEYz-au-xYnlJ9J6lXcfcjVSiPozcGJFKjxllGa0RwWcJJTNxIKUL8oFeM5s4ERkyj156ZEhOZmW2Hf_LiYy-S_oVde1s3fTbQKEVXJlV2RkNzqPn_6P_2Bv9sHbExzn8IsS1X7EuMTXLJABp8E2JXXrZs5XG4UkKcu-ztnSwpdjFV4qz5IWiuIsYW8UPQPBwMzcmaLL8U6kJz-bMmKb-W7MOpefSJdwqiS-Qrsxua1gGXrBACcEFfJzNAjJoywe5gqOb35RXWwbyGsjj30_MA9wLel4ED5PGO-rmVUS3lGWz9hia7SqO5RN9eOtNu9e7M846eASjhwO7vw93olfedETkzSDJT9tX5tCxqDnFth2NV07OOroUc7r2KJVjKaGgIM94RFEdDVkK9e7FcsGR6TAZRvC9j6Y8wYiIUTb2fU7uWHJzl5uQ9iDywz-9tdFMayxovDuWL66UC4C06Ouqxd2g_wQM00XMsfw7EfyAAb4mPwh1EaMSkinYKiExsdWnwDDBo4sffF8Dx8JQVsGwbbkU66SdNkz0BoHGy839egPWsayIPkQ6yQH1V0vY0KRES8EcNqXk_uCDn2IKs7fcAO3RmMEdR5D0OJ7NT9ICTrgglcx3h6SnjVqcMJRwIFdWHiwIkvPIl411UpMfL1Yqk2ksnLTY8UHZ7fZOeoKOlsNbb4-Tl8f4CBhcwNj5xeX2VmZ6m1vT5Bg8TSElVV1xebICFlpu9zNHu8BgZNTpif4mWmKLS4-b4_QAAAAAAAAAAABUlOEcbwff9_WAsY4JzhAJAlmu8Ol1A-1IRDqOwJygO9-4FB2V9P7bSzxIDcBJFZkq58lWLBwErFi8WTp63Ji-Rt4gH'


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _load_json_no_dups(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_json_keys)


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
            doc = _load_json_no_dups(sp)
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

    if len(impls) < 2:
        errors.append(
            f"RC.1 requires at least 2 independent implementations (got {len(impls)}) (DEC-20)"
        )
    if len(impls) > 16:
        errors.append(
            f"RC.1 implementations map exceeds maxProperties=16 (got {len(impls)})"
        )

    class_ndjson_map: dict[str, str] = dict(expected_ndjson_by_class or {})
    class_ndjson_map.setdefault("all", expected_ndjson_sha)

    # Validate EVERY entry in evidence["implementations"] (language-neutral per DEC-20)
    resolved_classes: dict[str, str] = {}
    for impl_name, entry in sorted(impls.items()):
        if not isinstance(impl_name, str) or not SAFE_NAME_RE.match(impl_name):
            errors.append(f"{impl_name!r}: invalid implementation SafeName")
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
            if len(skips) > 8:
                errors.append(f"{impl_name}: platform_skips exceeds maxItems=8 (got {len(skips)})")
            bad_skip = False
            for skip in skips:
                if not isinstance(skip, str) or skip not in CLOSED_SKIP_CLASSES:
                    errors.append(f"{impl_name}: unregistered skip class {skip!r} (outside closed skip registry)")
                    bad_skip = True
            if not bad_skip and len(skips) != len(set(skips)):
                errors.append(f"{impl_name}: duplicate entries in platform_skips are forbidden")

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
    cfg = _load_json_no_dups(ROOT / "spec-config.json")
    floor = _load_json_no_dups(ROOT / "conformance" / "floor.json")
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
        "normative_trees": list(speclint.CANONICAL_NORMATIVE_TREES),
        "excluded_non_normative": list(speclint.CANONICAL_EXCLUDED_NON_NORMATIVE),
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
        ("leading_zero_draft_ver", {**valid_rc1_cfg, "version": "2.0.0-draft.01", "status": "draft"}, {}),
        ("tampered_normative_trees", {**valid_rc1_cfg, "normative_trees": ["profiles"]}, {}),
        ("tampered_excluded_non_normative", {**valid_rc1_cfg, "excluded_non_normative": ["profiles/drafts", "spec"]}, {}),
        ("omitted_normative_trees", {k: v for k, v in valid_rc1_cfg.items() if k != "normative_trees"}, {}),
        ("omitted_excluded_non_normative", {k: v for k, v in valid_rc1_cfg.items() if k != "excluded_non_normative"}, {}),
        ("uppercase_https_scheme", {**valid_rc1_cfg, "spec_base_url": "HTTPS://curator.relux.dev/spec/v2"}, {}),
        ("onion_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.onion/spec/v2"}, {}),
        ("alt_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.alt/spec/v2"}, {}),
        ("home_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.home/spec/v2"}, {}),
        ("corp_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.corp/spec/v2"}, {}),
        ("lan_tld_url", {**valid_rc1_cfg, "spec_base_url": "https://curator.lan/spec/v2"}, {}),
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
    # Verify speclint.validate_release_config unconditionally refuses omitted normative_trees / excluded_non_normative even on draft configs
    for omit_key in ("normative_trees", "excluded_non_normative"):
        omit_draft_cfg = {k: v for k, v in cfg.items() if k != omit_key}
        if not speclint.validate_release_config(omit_draft_cfg, rules={}):
            print(f"RC.1 self-test FAILED: speclint.validate_release_config accepted omitted {omit_key!r} on draft config", file=sys.stderr)
            return 1

    # Verify live schema $id parity and negative schema $id mismatch detection (W1.5)
    live_id_errs = verify_schema_ids(ROOT, cfg["spec_base_url"])
    if live_id_errs:
        print(f"RC.1 self-test FAILED: live schema $id check failed: {live_id_errs}", file=sys.stderr)
        return 1
    if not verify_schema_ids(ROOT, "https://wrong.relux.dev/spec/v2"):
        print("RC.1 self-test FAILED: verify_schema_ids failed to reject mismatched spec_base_url", file=sys.stderr)
        return 1

    # Verify load_normative_rules catches SPEC-10 open/pending/draft/case-insensitive rules,
    # non-CR-* OPEN-QUESTIONS rows, and duplicate-key JSON rejection (W1.5 SCH-H4-F1/H5-F1)
    import tempfile
    with tempfile.TemporaryDirectory(prefix="curator-rc1-rules-") as td_r:
        td_p = Path(td_r)
        (td_p / "spec").mkdir()
        (td_p / "spec" / "SPEC-10-ext.md").write_text(
            "### Rule (`CR-WIRE-1000`, `decided`)\n### Dup (`CR-WIRE-1000`, `Open`)\n",
            encoding="utf-8",
        )
        loaded_tmp = speclint.load_normative_rules(td_p)
        if not validate_rc1_release_config(valid_rc1_cfg, rules=loaded_tmp):
            print("RC.1 self-test FAILED: SPEC-10 4-digit duplicate decided-then-Open rule not caught", file=sys.stderr)
            return 1
        for bad_st in ("pending", "draft", "Pending", "DRAFT"):
            (td_p / "spec" / "SPEC-10-ext.md").write_text(
                f"### Rule (`CR-WIRE-1001`, `{bad_st}`)\n",
                encoding="utf-8",
            )
            if not validate_rc1_release_config(valid_rc1_cfg, rules=speclint.load_normative_rules(td_p)):
                print(f"RC.1 self-test FAILED: backticked {bad_st!r} rule not caught", file=sys.stderr)
                return 1
        (td_p / "spec" / "SPEC-10-ext.md").unlink()
        (td_p / "OPEN-QUESTIONS.md").write_text(
            "| ID | Rule ID | Scope | Status | Question |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| `OQ-999` | `TBD` | Global | `pending` | Non-CR open blocker |\n",
            encoding="utf-8",
        )
        if not validate_rc1_release_config(valid_rc1_cfg, rules=speclint.load_normative_rules(td_p)):
            print("RC.1 self-test FAILED: non-CR-* pending OPEN-QUESTIONS.md row not caught", file=sys.stderr)
            return 1
        merged_oq = speclint._merge_open_questions_rules(
            td_p,
            {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "decided"}},
        )
        if not speclint.validate_release_config(valid_rc1_cfg, rules=merged_oq):
            print("RC.1 self-test FAILED: speclint._merge_open_questions_rules did not catch standalone non-CR-* OPEN-QUESTIONS.md row", file=sys.stderr)
            return 1
        (td_p / "OPEN-QUESTIONS.md").write_text(
            "| ID | Rule ID | Scope | Status | Question |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| OQ-998 | CR-WIRE-001 | Core | `draft` | Still draft in OPEN-QUESTIONS |\n",
            encoding="utf-8",
        )
        merged_oq2 = speclint._merge_open_questions_rules(
            td_p,
            {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "decided"}},
        )
        if not speclint.validate_release_config(valid_rc1_cfg, rules=merged_oq2):
            print("RC.1 self-test FAILED: OPEN-QUESTIONS.md draft row failed to override decided SPEC rule", file=sys.stderr)
            return 1
        dup_cfg_path = td_p / "dup-config.json"
        dup_cfg_path.write_text('{"version":"2.0.0-rc.1","version":"2.0.0-draft.8"}', encoding="utf-8")
        try:
            _load_json_no_dups(dup_cfg_path)
            print("RC.1 self-test FAILED: duplicate JSON key in config was not rejected", file=sys.stderr)
            return 1
        except ValueError:
            pass
        try:
            speclint.load_json(dup_cfg_path)
            print("RC.1 self-test FAILED: speclint.load_json did not reject duplicate JSON key", file=sys.stderr)
            return 1
        except ValueError:
            pass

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
            "duplicate_platform_skips",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {
                        **good["implementations"]["go-curator"],
                        "platform_skips": ["os_darwin_only", "os_darwin_only"],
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

    # Verify language-neutral 2-impl bundle (DEC-20: rust-curator [all] + swift-curator [core-launch])
    # passes Draft 2020-12 schema AND evaluate_rc1_evidence non-signature checks, while 1-impl refuses BOTH!
    lang_neutral_bundle = {
        **good,
        "implementations": {
            "rust-curator": {
                "status": "pass",
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": [],
            },
            "swift-curator": {
                "status": "pass",
                "conformance_class": "core-launch",
                "canonical_ndjson_sha256": "55" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": ["os_windows_only"],
            },
        },
    }
    ln_schema_errs = list(rc1_schema_val.iter_errors(lang_neutral_bundle))
    if ln_schema_errs:
        print(
            f"RC1 self-test FAILED: language-neutral 2-impl bundle rejected by schema: {ln_schema_errs[0].message}",
            file=sys.stderr,
        )
        return 1
    ln_errs = evaluate_rc1_evidence(
        lang_neutral_bundle,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    ln_non_sig_errs = [e for e in ln_errs if "cryptographic verification failed" not in e and "missing verified" not in e]
    if ln_non_sig_errs:
        print(
            f"RC1 self-test FAILED: language-neutral 2-impl bundle produced unexpected errors: {ln_non_sig_errs}",
            file=sys.stderr,
        )
        return 1

    one_impl_bundle = {
        **good,
        "implementations": {
            "rust-curator": lang_neutral_bundle["implementations"]["rust-curator"],
        },
    }
    if not list(rc1_schema_val.iter_errors(one_impl_bundle)):
        print("RC1 self-test FAILED: 1-impl bundle was not rejected by curator-rc1-evidence.schema.json", file=sys.stderr)
        return 1
    one_impl_errs = evaluate_rc1_evidence(
        one_impl_bundle,
        expected_version=good["version"],
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        expected_ndjson_by_class=class_hashes,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    if not any("at least 2 independent implementations" in e for e in one_impl_errs):
        print(f"RC1 self-test FAILED: 1-impl bundle missing explicit < 2 impl refusal: {one_impl_errs}", file=sys.stderr)
        return 1

    # Verify per-class matching succeeds cleanly when at least one participating impl covers "all"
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

    try:
        cfg = _load_json_no_dups(ROOT / "spec-config.json")
        floor = _load_json_no_dups(ROOT / "conformance" / "floor.json")
    except Exception as exc:
        print(f"RC.1 REFUSE: invalid spec-config.json or conformance/floor.json ({exc})", file=sys.stderr)
        return 1

    # DEC-01 / W1.5: non-self-test RC.1 gate MUST refuse draft status, unpinned/all-zero SealLink commit,
    # speclint failures (including --check-graph & DEC-24 fail-closed jsonschema), schema $id drift, and Draft 2020-12 schema violations!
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

    if speclint.lint(check_graph=True) != 0:
        print("RC.1 REFUSE: tools/speclint.py --check-graph lint failed", file=sys.stderr)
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

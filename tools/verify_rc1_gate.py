#!/usr/bin/env python3
"""Curator v2 Fail-Closed RC1 Dual-Implementation Evidence Gate (CONFORMANCE.md §4, P-6).

Verifies an RC1 release-candidate evidence bundle binding:
  - live recomputed `normative_tree_sha256` (excluding `profiles/drafts/`),
  - live recomputed `vectors_tree_sha256`,
  - live recomputed `canonical_ndjson_sha256` from `tools/curator_verifier.py --emit-ndjson`,
  - both independent implementations (`go-curator` and `python-cocoaskills`) passing 100% of
    vectors with identical `canonical_ndjson_sha256` and passing all differential + relay scenarios,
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
FULL_OR_LAUNCH_IMPLS = frozenset({"go-curator", "rust-core"})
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

# Real cryptographic KATs signed with OpenSSL 4.0.3 (ML-DSA-87, ctx="curator-v2:ml-dsa-87")
# and OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") for --self-test.
_SELF_TEST_M87_PK = 'ErWsg52syqSmyVlAU1UpgjUlBuvY0JJIfIri1UxQ08Y4GFasWXos-Kp6i5WHqmTMv0Qw2VVzx-z3BmVctD4ndplG3yDmbSbDBzC0VjHiU3f0SXRpjZMjgShm_DrxnxW_Vi04NKD6l3sf4JT3Qj1y7PnxC-g4LhMenBXiXcHRJn9-3L_ZEF_QSD2Iw3ghkGcsfPMAOfKtbmZlgzrfeDKKLHSVAC-DS6Aj8cHusSrPBjUfF6GYKEsHczAuOTi1MQV3RaWaCND6dJw7G2zSetAcfQdaJDX0kR_U0tJQJzeOVc2UDF96CVEzRfK0h6douglSFwaic8p7vS901jkUcV2dlKyxxY8GkWBLDhXrJWLt_pZEXWp8lq-ppnT_4oAndfxM2ceHqIST2FKedURguXm1xiPDDjpXW0X8pmrlUOE3FylsrpgTScp4uxYUaxl11Gt-jv1hhzON6uEYDrlj61Pt8K3D9QIMAmxLROPGqlEvLEsB7H45Ysb_cYMTZd2CDhkWmuEPaP-Fms8sphcr2wYwBicOYxf6SNBlDGgjIL6MK2p_uRRsbMZ7yjDxQbO6bbMKGNG_yiXt0pV7hjg8WJZ2okFnl3geWJEIgabGViTJLPxwCHOzinOY8XLW4-o73DzMxDNOqC5HW5adpbGjmRsSBIdN19xsOobPLS5KcRsEdlsX6589PiDuokdcEH5ZURCDdHo00RP6JpG2CIHZEiKBktoL34LP5wKkvz-DU-pHvY_Nn14tlo1lyG0Lsph6kXi94dsyP0VZ2_ssKuX3x4XGDR8V2FPIOSz38d4_jSKze5dPqu2cKriXGE7kArFCGyfXdGoL010ZM0xeNdSSgbLm-wqqRcr3f8_D80dbwhnYkIuOVLyqC3LAJ4X8wy1lZ-7hJVPq3W5sHK7l0FW2i4YA9B_f2ZRE8q1iR3U9igFieSPNgba2b-HyO2kZbATcnf2OIavTxyqzlN7PQKWzSwWqVKx-ABdZOz_6y5YWsSossAcW8wOzkkV_vltLd5_9Hm973K2yzdubhumJaL8rcz5D2SxB9YgRG7OosdALNBqLml7PZ254ogSjeMVgI3rOzHG0t4liYToVPFkuVGrtzLm_NxrSIgKHuvQDyHnAPelBs05YnvW-CV491uipAHEje0S8DqHWMFqetqxKwMrzp7R0U-fgpImfkoYYM4Srono3jbqkQaPA7IMB4I3HKIBnF8JP_yfhi5c6DbuKNBNvl9DICZYBGbuI8V2kG_lTXZfjAyOzgFqP41PMVKOE1Ve1WLS2d8Hx8PIxEpGL9Q-csdc_547J3K-Gy8RMqNJrOlNkyEspc4twm1I8V3hhyFWCio9-yksyugBzKDzXEDeuW0H0tJ5C0BwOGkV7Xrmsv49C8WN2pQ_rlVJdWPj2X9rHfHZpQX7sS4Gs4LRFSoytasYAC08kGwg3xvCUmKBV-JKFT21xqWgwWzW5jvmisMzXLj9EI1Qckbuvg--SHkgu33kgMFeq881BveCRtpkVwDeuPp9osFjkMfxkr8Qw6qa3t6NIUHCWmxe_TGzF8fVgBcPenUJsdi5xo8le2rP6ereIeKT9ZPYKXLXiGRe_K9Ui-ZqcXMxW_BbDfXefozHXzPm02VeuWM98Gv6w9kl6SS4ZcDBqBoz9a_dC93SszhxzkF1m8aUMmECVhCrh13sJeBteDq0cYaCbe_HxwPySXfnVgyTFs3vQ_pXftDOPsl9JFT6oQR2zlg-A3D7_GyeC8MEHgT_oCMzCD-RwyG-rTs5Oa_TUucCDTQYRYNQoWeuplDdCPtqr1hGA9hUkFPBwB_FbJ3_xGYBOECXEsicZOTcCbsVOOjGvbCsZwQJ8Fj4dvvy8QEZSHmuqJce7aEGCs7M8aji8QwsTakjx3koYhhcaY19jqF4Dm48B2p0FKTelM54DOXoUK2E5HcbF1P1tVgryFZkmxtKJ7_nl0BdO0Yfzpdb-e1zx3zRziB1Ht3G99Tmpelxyk4ERoyenFJaVNbNV5YQu_kt4-Z1Fh3C4YiW-_uZfB2UhRDwAy2M6e9G03qFsm9X1VETAW__3mHUDmaN7RcFMJsGabmzmZA77d8FGpjZ_G5C7vLxUZAidx6ElWEEIqVIblKdCg_4mInY47-EhmbSmBOqeFUvk7snFu2BsrtsnynTwIGjLXLkxjVtOjrEYS3LJ9iM_UgXtTGT-bSWLcFGQxnr_1ptqvWl8Zs4gDRjkKeBQuM77siWAnTKFve4hRDKvWAwPv1mjPjqNkgm-y8C32hJAKOjmywP2krjzQwubWQNggRxIdC67rPtcDfYzmBwqdYR8oMqwfFUlayYlw464N1GquwipVIiOKO-XjPn3aMcwcMAJhoRcmuRaRN8U3iSl7hEvwVSVo2m3sFy3T2tzwVnoUBohmFFoL1sojTtEXNoesWwNZRuQgQkN9lXJQw74joYXJoPIVUonYj-NewtC_el3KhXqD1lbOce-fhSgNCpSjbuORKfiM9f3VBUEM-FDJrb2kyx4_lEzzMsXewvzSaGGpyD5tdA-kwU840FDkhi2CMMHfpGRMFiZ1k1jGy01EwM2rMVyZLaJLJJUw7ANDXc1Sfk5YnCpQ_b6aLDygWcLTjNQ9PBm1PzuuCYKDNtw_dhHenpvSxNLxf36UHrH82YieKLfcV2-NcvviHvFNxVJ7xprzGtMkaLHQ9-gw9WsFBpiy9nZj5yZSE6Ihzai5dpvIEcPVVUU5Vc11GkcxMnCocvwmDOdZ-P_FdpH1DGnit6XTPqnkk_Ql-BWSz2VTAl1-_1uAmxT9FPocHtqGjfPHnq9JutA_AtLqEzmcYYafzYjkgvCqdKSLOerMvF7QU5obsEeoz4vXUMhUlkt-6I13M83GuvjahTCYPHthjSwYpcJN5D6yN5y7sun9qD4B7lmzuD_h6LBMWymhubNzC6JX_uKwvbv8xWVcHOdZjSMum4H88qepGkL8Xw7hBGbk5-bmQV4QRssEVYSEZxLtPju57VAcDgtD4oWdtEWWzGkc6ok0A60WL4enb61iq6l5tqXHYrE_TVZ74nWPFeIUwcFaIOu8nUAJ-mewZwkwLiEnjUNTyvArg6fwLnX4ByWspK0g-fpqFR_thWeXW1lPpP1-uC_CC302bcNLxg1BFDX0tvHzmdLbBLsQgyak5N8l7ZICEilhfskNvS4Am9a-MwGiyFaL6S1MI7irfUjiQA9SNsIUCzJbO3d3rbTRfQ_RcPwG5B9_wROa38E5LH2w0BSK3jzfG4UY7u7Wu1CBXaXhg1UcQRiV4Kg5ZAjwyRc-hoklruqfpQb11rYnzGFxN5GqN8IZyogkIpcup2PnZ4sQ61t9FwW3nGzQUwJLJDu6OVRe5q6MqBJBVAkUSDDgrdahlKB8Fj-lL2EBmhmQ-mWrqDAVaOsv8BEl7HAF4C1bQAT_JgMz7NnzxGgclVGzRR1pPORXCaraQz3yisa'
_SELF_TEST_M87_SIG = 'gK5Ora7lnXFeWBC5o1jvOFKNJM6Yc4KLm0xlbP98XgVrenhCaCS3rHehYxZDlxVE3fri21J97TSvsPR74hNeFMyI_d72pQY1c7oDgYsk03p3V3dUm2-SUuBOU_FwtzfuJnSYRLFT3LhbpDPhXe2Ji3Fw6_BeQafflPJmUovxS4fPwVJPA3qWT701-bSL9dXVpNhYwluzJGm1yttJm5GUivo7p1uSJQXqjGVhuL0WE9faIrSGFPmFZt4zqxW5w_TBpzHvlWoOfWymHdCu7JzOCzBzCJwn0quMMqyMeRk67077hKSwVLn2bA1QnVzPHKpMBXsQIpJmeHl2Lr5Pj_vfDPGwf-2RUHotRrsM6ELkkZzbKbEfXS3P-Y3BA9aiNB9fQf0R_SRt17BXG3qF1s8nlejCKMv95T0K5d2qLunzoYrsujnxFeYaRJOzkf6cAMd1XFdai8OKvmRW5A0OBvQWw6RWB7VZjW2W0oHcJdxrqE8q3khZqjd9AnChVPzyPMDwXjRZ-v5y359e7niyS8ESUbLmsZ_U9-nfgQ8gn5JX_xWxOr_bAPrGG7ozdchKyKZXGKWxXVOCNJnCc79a0FV9N1G3O7WrzsiLYQ_eA0uxB9lEIXFJDN5HnIPeSWpSi5AYqxlz3wYyx98pN8YUzGraCI3yqzVp_mg-ZRSiYmnZWVfstpmIL9Cu7CkCVWiwnWR_3kpoloxsR68hVZJvKuoYoJ1E8Z_-0izijjpAKKIn90E288azvvE2ZBV5ea1UO0v8f5pqZeCB-09sskrA_moDM1SlURmLsKooeAf6nLqiToROuimWV0t4Onk1lAaIMA8u17Pm1osodwlNFhRok8I8-L_vXtkNv9tI2Cpjl5ZYZ9pjBSR4Qw2T1o3QsvZDEj5nqoiIcmu_G1nkK8KNylOjGgq7pkK9dhBBytP7jgXrhqDQaYMR-iW3e8cXzxPCtMVAKo4hM8sC8XiRHvOjyPpwgGnifkyTWwZIyZOyfR3rgrrnGlYrmUqBVQxsvz90qidcSen6STXeaqn5fHqV-CtzHwk392PnfmgRoC9EUQOhKAZ2yvjUz4lTegaxz2vf9ABI6B09hNHMyCiJG9pz872rsqM_Wm_lGB_LSGjG0XhoHFKabuOexO8EXKwydy0L4W_1yVsoiCd94sRVFWzi0eflg7Wspi-NEcZvok8AFUXp4ivlGv74mhvHKVjGJmUHHm_dDQWYCpdXjASoeubOU7lwG1KFUNhJYpeYrcES5QrYDPVHGQ6aGQ5g94dZgy_EQMuqIZt7HO1spo88ySEPaxdwpFv0I4pX9DZRKV-BX5aUx32y862BVRlMI6hzxqiIkZDqPUsv7YemIY9-1uiWq7Xc6ykjdIQFHFx47M8_-btTPWhNBM7Ww1c-vOXJUFJQAt4FCh6T4UYxFDd5cSZGtsWj1MsiKhMaDxUPMYm9s7OC2o1Y69_pYKSPc1SBVbtr-vi6ABE0EcK92sTSKwa1ylrmK9jpv-kK9jXk-n7dpUN2YkByS02djzng-R_5pj0h57xL0UDJq3abt3qMK-83v6oYyLFXfhnAq5bya8lonWtoWLaYXK9pTuyAO_PcGYGShk_UrzNZ4P-xcfK6zNEo1jxjZIn8rNaRWU5N_nILju8V-Bnmj7gMK9728QKH8dXMpFluJ4ZwtlKF1pQEVVUkiXH6nQMsdyDiZcFz5ToQqEgPqC7GUJipS_3qTxxo-9U9u8hBm6yaJ8C_KZVMGYlzcs_xKrBzBQTQZ20fHtEcMskggHbFUchmNZTRdmnvQcWixqZZ0jj8bMd_aL1BGDGHf-14G2fdLytCXrxdS7P-qIhYD0ufLrqCCIs_8Zu3Q7545eVt6IBPHOauPjlXJYWnwGFTq_0wEBABzno3tLWtjjmn85Y2wrQ5DR5wBkTmLx4DudGkt3FI0iQ-vRehRg97vRQw7EzmKszmyHdjgUWJqhrfWPlfzvTllVIuZUwIsACjHtRa_aKiP70rwiIYC4hnhf6p_beNW-WI-_TgnTq-EAsxHvQnFvmacK6ceWfDQeCyiwSxlqFnkxsspiKUbGUtezyWOH7DHVV6nYQPMaoW2sZDjDFcEsNvFzTwGQA84Cmuk2LLwoHUEw7bRP1P-UlA6I3X4JBKgM16Yq_7xS4EBlNDOzjQyU14ghuHgP_6Go5ZQdRpdu1yX-QeaQkrtwUMrsv5wogY9MS85iDD-bw3anJAsgJQ0h5O3IFx_mKtilwc7uV7TjrnNVrpDJ9oxLgBdlpL1JOxIx49cmglpVAOOgEaCX4cHPeDLz5Job3oYMeL1pXBuGiRfjt01zKIum1EhFTLu_pjfejWUU_Xfd_LwSBMF0fuHBvvobUArAqzzm_6cfXxG0iIcQeLa5zHEpuETj3C_bLQOVGKSEEGWY6S5L0Ay-pC7GUw8mkr--VJtu0SKyAQZ6dnokbF3q2DixPYErOFkK2103WjP54-ZuPIhcAn2YzkRRHQ6xVP27fI3akHykfUiReK1wUZIJm_IV5WqMAXHAmEL50epQUFGkmd1dR9vW7yTU3lXKeIZQtMQVi-Jt-R_jChDOQq67K_3Uxq5aMvjasR0yzZ3iCLjKz5IkP349_ZQW7SGN5x40dvJSVNMaXyiKUG_j4u33HwD33Sb5RByc5NPj42Y6UzZYq8dYsPPo7iB_lL0jPWexNy7pEw3PNReRUcCrj79embLy7O9ZWstI1tOmpyJ9wHp-bIKtSCElvLe6ZmndjZkMWRTE789bckbq8mqyUsYxvoJeRQc2dLnVTE6tOjT0F31ygBeiC2HJ9RYKlWNZkEbwKtZ990r_45hgNYhO0vPaBQ6pfnc1laiXR0mprvrPCBFQ6d09NagPktiydgTAMvzjATVsdMWgl27NYXTQgqgWYUlvAi4DdcB3aIkiPQ3UzguNj4-g7RpOYIzH0-4K8301Kfw675a1_EXR82A7BU2sfPeOat9eh_OTF8ytlqHVMk3F8FS0u1ErAP6Ckp16gmyq0avP-6kDojCGWF41qNh1P2Ov73uOzySgaBo2K7XZP6g0yhtq_0bmLPpjTLMVMt9NnrJaB8Om6rCL0ji1AJEpBCTeiW8mB-ONeXUe5_NOGpkvf8nfkDtp7xUBeZHGMewJSoYWoBbPA18ttzBTHOAOSDuBiYmzvitXbd24CzpkZKYXVR0rJWtOE1yXmxxwlR2cEYupGk-qclznQgu5RZSmZccmASc9WeK-kZRNo2lox82zDopxZ7b0p4dUkxT1a8UPKlQ94-rWR8XFHBKy2KBN92_bfvThquhhrldhGPPJ4zkvO0ihdZzXAfdL8l8tHTO1tswXpdA4WyHm3lIv0nH2cpF_tuEyY1wuXCYKd0cfvctKnV6yac69nyMhkw09jzneoQtbtTXl9BRgzdUGSehHKEQPhXXR5ojeGvjerHUKALpJJHO0QRpXPtkWcu8nbKVtghiFhXbPoTUHZLa0HpTbAZ1RmdOOqYsGNG8FYFHlunAAiMIm7ee088tC6c19tD52L_fRPZNw73mlQpLK6YhsPWNzsMj7AnCTPYNDm-63zmlvIvK8VhiyId5RmXsEHJw77iTGXfTBCwiFfhtQHwilma5T3rV-fUBMavyDx36-8VkLmD8dXW5SJOxDaBxqkTEU92FjWMoIrlMwqxnLMiqLgJqTeI0wuVt1254uTOpQBnhEDnql2qWwzk96kQhbJOsqL1-bgeVijHxqz2ypG0h7P3DHOHDhlnNmg87hibZ_uT2zC50MX5EhptV4BvMZ5fkKCjRZd8LfjjepU5QLt6Sx0RdAuTXTd0gs3CJ5xhp29sEc1s2tO4ofkYWrhJ2oZf3kwyjX63PrVfKscE9G5rqPN14HEVUxHAWueUIvEYYJTees8xqUG23LCn8Gr_yHGRp-qZv2PlkIHGqqjdl-O0RCi2qipaDcXYmMFXCNEcygEVY2JFLmbaxQDZ1PRvFVyygzajRn28DVkpDyHwATByroQA69hziRjLU8XRLTQdA-DMi3OcCzSdl-mvcJR0tCyVwZ3Lsxt25Lw8bUB6XxX1ikMcBL50bbnzBcHhZrJVtoeXvuG1QaL4JkzNO9PYyFgc9ExUZlVXKIe99atDKP0g30NQFkCBGcrhewhYJbOJWPJo6kOeS06Zd2ZqrFO4ytnwvTkvS-egmUnRTJfeil_p_28hu0DkKWHD77_SGqQBsso131_j6PgLJpi3AN64z4YIqat9ik129pi3Sd0ZKCPe91Qy6aIXZarFL-rkiBeqFjZL5s1q8CStQD5Vkx1QuCzAQdPirml88GyLBxnw8Kjd4PbWcgNWRvnfLerGQMpB_8ye0vZ5kDIPQdAvn4dvoqSihtRbnmEC2MznC_LL3wP4lRfCKkw37erOyP0FMhBUMAUtPr2Qk0l4i1CFNg1RejGqkpR51Mt8bwL4kM0ICJ-oY8iuJ8aIae7yTBO0Jd9g1MujpBdRIKsjDcAPTr0333kst-woWGjVgKiy0I29zeYlevIBCdsLhKOk-kWgHCT55eebgkT5an1InQqwm3VkhJGTivhpXLVxQNfptg1IkS8O-mc_9ymujTaEkeO5QpblxlTghFNr7VPNWpoKD-onZmyydbR3vEUwSos1lqbGy12RgM8swkZbOnEMZIbzonaMm1oqiDCfyMKKfIN_k2u9Myh81asiuSmI1usf-PdJwKXEtaojVQwdurP7ZtubkdPcafmVSta9NYc22Q1iQzFPc5zzMswLijm_PF7J5OtZTfOWvUZB6K0_xkLlrMfrqOjYMzCXdQCgn_MOrkRRn3JCNkhestjFD9CcmGYQ-rhISFOCIc4l0pFA2sS73Rh8kp9Y6YpeWVD4GKn_iyh7cJqZuRb5q7QT_g1OpnGDnRFvYj-6ApBwqO_jVPrF-ErcK3lgtTXgtMVpNYaUN3lBRXg1OtMbqm1LhbpX4NX6v_fRH94igCKvoqWx9XUPpnxktBQHX5qF5RgaZKU66ymg2oo8IopRsLXbljWXBom-_WKzzRM-fmLjH6SGNFjxHGggB_VQag5FygmH7wgMwBpqYhyhYKWE1VwFhV1ww-wWvXU9XVbwmc8QpdZxBs4lY7lURR_3lRy7n-yPEEhq3x1DbDwFcAhJm6tQIA1FvN_6VQ4x2Bzk_EFwkXsI3nN4X_i9_YlSrTcWD6ZK_4c50KaIid2pxn0LpFYvHzHgCNN-V1hUDfu5Z5dlFyvX19jl7rg9s5ykPojgFQ81WNRXa1S0FmoJVXVm5hT1Ksj7lkbGUlvYJMA3Wd6kk3BpAvxHSMc-CKTd0P50o9gVWnDLPoPDuh0LwJDCaD4UUqOhyQ_F6iI8QGSsN3sdTKBJ8ZBKprxKLzI_KJk3lqvRvqP2YymhXAJDxf3gB92czkOozOSHuaYAoiwFGrrq8bSSd4Sz2p37MxFBWThSVSBniEg5Ga-kMQlf3Zq3I6ll1SOK-zuXk9k45u-r-5vdQaltSSl04nJ1EHCoUfKE1yz_Fnp-KY_j_DX_gEnfKus9DSAy25Xs3JRT_2CmOG7QiIW6xsqUShL0ZqoxaqdWyqxjMae6Ozo24Z3fu3lUEcri4u7YQYCmLwJB1bPQB0whNiVwAlvkJm2ST8SWpfHduCixa29YgXzHQBSbHsP-EO5tu3RcDISxWdetT7Rne-3mfJvsTkemRS8FSHwavKPxeuze1iavhbqlPZaWjHgBZPpxPjMBe-LCnSH3V9L5QxNVH1ART7F4ZCayIPlj-iEiDjx0WcKMQZg2-VKf0WtnGPlmDMaC1-HZ3HDW34FgxWfB8sJAks4z7oCJ04bOgV3NHjeR8UKE9Avqu4GmNNdzCfhDepxnirtQMrzCrtgOn-qqnVONHcJF0X6Sov1fB71Xo_gzoshWO9MRV7YzoQ0JbwC7VYzTz6Hxje4vAWnfhoXb-a9H0IXBDQybDbUW9AS4FU4QeA1JrPoMOYIDkq_wPHkbbBh9JIc82cGKk446xCc-G9xqiOMtyLqMEDMfZIlxysZepRDIS6cn44ExJhMEa9bZFhyTyg159Df1t89NVZIQZF4WNiTiid-dFg33yApw5wnGy5jj8TNbcIqUocjX4w4UOoLF29_n9C9wien9IDFVrMfjS1Jpz-wrR5fL2WhqcoKet9nt9zhtcXeys8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAIERYcISYvNg'
_SELF_TEST_SSH_PK = '9fihcKsnNPrOpnnOGgXAunT4pKeC37ax4p95W9IvbQLDJw-6K6y0KQAEgtL5qxjwYf9Ci_N8CUdO8nIjbsCifj3IG39XkK8StcfpUkJSX14fj4cFyBlPcrfNyI6aFZGKhn5BXvT2TzBG46z84_XBizfxqtK3GU7v1ft3T83icfqS0jcqkmhXjTPnE8JtvjyTsI_Eg7DJ4xtmIZHyeEC0mnQwy-yuTBFIk24W0vR3WYI7jm9L6Y047xfrsCpKM0BDl46vIIaDs_MfO5HkIJ6RmdBj6v64cHM0VBU4ieRbtRIoV5d5N_hy7K7CY3xXke27RSYbfl1nXK84gnnnRPwEZR-FDQfHRiyw_8SltPmtOlFCGD0rdyctIpGmj-jWjQ8Hv-Wfg0croqajJa5LWWehDWLtfEdzJ8i66qbEwr4WTNHB_aOA9Nln2K0j2jWJP8SpI3t8cdT0rltlFGBQDz26Bqx3WbiqNyg-ehKJ7fcKIAkl6bxCW78mTAGAW1_SA_SlBZPy4l-qgiISKV-Nq6ZONG1nEQMusotkESEpXrYEgInJPcXGt6KTxBRSm1Ne9k7fZaiyj7ATy5b-Xv6nAxObq4-F7rF0Pu5pHdXBpjDrTNFgGbuDUD2iMs1MM2058nf2UeoQSqxvZjpyaL8H9yoInHDjWkCGhDTs50hzTYfkuo0cv3A-AedpHMh0_HZxnp_JjWxea7j1fGQgDaPBCzksjfRalqRfk_Lej9FhXagMD34v0xf9TMylrCHi0AS6UasnbnuomZqyGZEK5y0kgaWwjiJhwwjnOGaa-6KZ3VkL3A8mb3S87HZ4ZfoqlsLrpUWPdlX7rjBrVDdgcKwi95JUC5GtFzdqjG7XraMgBeg0_pBYacxF-FBD9Os5JFn-PGI9r1cN1-dN8Rt-kwQ_VjSrLdexN-6SvMmlF12vxB8o4-yQy_CxWFCRy4c9rqfrxm0BEDXif06E3WnbUnZOMpnZeCTOy0CZ5DJGutYplPdtk9S82kAlL1AtDfjJgTXPYQkGsV6hg6_wyk2_lrla4PHSPqmia2PcKwxnHN1l6sq5qOYLmW9w-O99CZUomGsLCGumeM07dN_nuj0BhJGDOMqk9fZ4DoFHT4Rl-DKg1VgdHRNN2LrcYMJBNcitlcyD_ilyisSM2IN1Uob1UBpLFPi1NIsVOo1zjOvPebQTyyv1AoQE3chN6SJ4eBodH-zbj5NFAqO1a0tjK3mAzOl5cdyE3FLKbihZDb2HJaWpwT2TrC-_nxjp1Ij4CiHDmeUy36CUYeDp91Y1FqNXSjt4eqqRcwZLsZCVqxQYh0VqcEEPdKisey780MAQIwz0f7TNvJd1C9PMW3Ht8hlBP8xQdt4u_KPTSypg2-G1b3yYVWSmVtbWSdxuS-i_8wkBkUA3MctaQdEugDwF8ELtWewEN7mpRA2WP3RZXfF6rrqv4Lok8ypTreIIKNFkYZnXAetZAfkAbmL6QIqyUA-xR8nxt6jdUQ1FZzw8UNZEkdciVi-Hqwi3Q0ZbIymA0uwCwtvO0vwRKze_UfB3zK1vqqJ0ZnqxPRV66gQnmiLib7EjMM7hiH5_1r8vHp1uib4Xpx0Q76nZuTuzmnGL4EzTu0eumDygmlp4acJUq1dfbejnmwk2VvKhDk6UBgCNigRObglEPyjdDlVE-pUH_ytpuoEXUV-RKlQEUygaKpqWFlrrGIPUIqEoSAODm6vxdiC48vKEPtMXWiAhsZOq2GDc2NdsvIO5wq2dRlXKgVNtOLAUG5WStDa42z1kqJk6vhRagG2Rxxfq'
_SELF_TEST_SSH_SIG = 'JrVb7Z-MHxIptKQawOJfxxHolyH8LljaSgh77ufD1AJpsn9SjeWCFXHIet4UIvf7YK3-FGkbYwkJFBgW3IO8Epjtc55dsyzI0uOt7jBG6iu8-rhaGA3giyp4ypkzsuN3S1yZfa4odAv7U7FbYNBI0HxQ0cQQOveA68n35sF099BE-Zn4gn6mj0TzHnkPIkgogWk__KWz6Lkx7ksTXDDVa1porI9hpK0y32JOM_ietmbqEFEp-3m2J4dvpQNFpweTHdEy-kqXSfjZdKDfmDl6FXZQB1YgE3My-5DRGzsopU2j_ij6Vjp5tfyId95zYQ1M4iZrMAzmdMdL0_0zbLPP7wchPBUbMfNKjO5v5pkgUJq2BjrIqXhMTEquZgmmtd-BWLPo72QgmrPBjJKpKIK1pHb0PgWqkz7St_itbSUEjmJuuMKtA3V6D01gtYQGef-Vvnle7gsDBdm7rLEYd01Q26YlJZyBFZH6KWllQoIBse6EPxfyzElg9Suaklrye2GjiSBDmOx8ZWK4vehGaOeHQ7zqUJBlGS2eUsz66k7oZG56cWZahxKs3Citv0mYlNnKGE_wMil7puyr9Rqqs7QMAqn_tpV9aIXCc7ikwmoSf0r3QzKwKskKQPvtadWaWmmKf-O6Y4GwbmhkTakjmMr8pViD85IH6LXJVmZttk6yPf3vj8Fq2L860cvjp_D73d-oFhfq_Wour413tvYcIwIERUaSBRpNJ9wg6-0KfM3MQg8l3E9zl3DOELaGn3LJbOTDE_w77nAEEkgdDeFpgSZMnQ0ln3YVO7rOYUfMrycMuCiCS5ygG1dQJaNWw4ay6Kr_J9F5lr7a6RlLMZtyOEfTOkNpxZL_2FRfiFvduVWIPTDbLDdwL_EjNyk7uZLyMhg5lcmCHSu2_IvJ9pHX2ddKxNAL-9LKKwtOPOnBf0a9msOSVfmMmkBMMHskK09lPGaaqVr_OBEOWz6u_P4BE9eB1m9ZJF9bMJj9lYqvKWn5JkzMyjFnElFgGJS80RZzsh2G7Mgz4bj-x_Tchdw59g0o7XlnsHEm2sbZhsvLTE_ilmjr34mLe1iZag8HEhrfac_I791X1M-3RammIbnt1CwqIgEkvUYspsso0lhxJW9mFDDF-W35LjOtQJW7dkkQQUIN4mjgyikl1RpZte3ocO4hIVttJvq72csemlxplOiVWk9qvaM4iEvIPzIlx8LD6OyYP9cuagRcp-USRgGaLMwWUgPckLYQXIVmdLH0s-ScT3a-ESlaLH1Yxfxhrv6VMMPbrN6r_jPf6w4WqperZcQgj1wGbBFiWT4hqwyWQmxvPk-MlRCmLpwfljYgypRmT1uecidr3yTeHHCX4MOCxQWirTAFEv44tUVnVp0ufDVATcWHxCRcigdsDUsuqCzj_On-y3259pPgTyLnLEA1ij53rigxjNL-hLNTIdhM124YQOlzt0aXmo6nFvQ3LqSOPBTPLu9oIb0lhmN8NoPgaS4-wQSdzVni-lZpJAB87MjO36ky650cOOVZumlzWJ9GpAu6NluJTVFLfvt9lXCxLE960NdCJkxjTtjW_JziHURDJsGIWfgjDK2vRp78k_LA1aL3qDKJk429q71JrlGhunqYO7-4Omr_vZgveeYKKs-4wMvL3Bfud6XGMj2QzjveAB6Vo1Ajebsg6iVf-0-1Pi57cACiGztlbTTFeJltnse_Ze7Br3UOeFuzbEQ1-nhEn-a-FuOPLFhdDV6JHg88YXyHXeR_Hf_lfg7EPhOr6YP11vIbC7KkmxUUFYM3ijnq_8uokvTPTt6NGKyZmk-uGdEpEt7hL7qe9KwGGZnY4UU79gHABB1R_nColOIcaXuejv3iWUh73AJ2QE9LOHChE4OfrH1VAHgRadxd2bzA1rk6PoDdxpBsTko8pUmoznMfBlDeM8SoNl2kiJcj6wHls0-VSdWGJ2TeVjat8SafBWoXpJUIskbx4l9nV7MDXSwDgPYprWppr4CNn6mYwLy1V9g7GWZTBS-l2DnpvedtKsEi6_M0BkqQGeHQfBHPWI5l6EaKtszDqXWZ29AzIyNjsUEWUps090TT90NbiTgLmc0LJAwzDwVLfHEBmeUcme2yT3ncE28bEMakziRigzgLS2qs2rMBoxPex1lkEX1Vm1guGp_TL_xRf__9HUpmKvW72pkrJZfIALtNlEPoRNWzb0VKXl_inM71ifGMgOu223lQy2p1482Sb4dtpu6QZSZo-PAAoZARjcXpDxbXrltjECbKyYs7YPU9HVaELCi_Z4DQooLy4jSWmPHUVS5jqwtBjSX8Lzd9l0dZJTnAi2T_qpefdZwYBq_v1qWTVWAA04hFI4AvGdsQhuMCO9LwmQm7428k2o8sIxMdueSPHCF0FhfVa-q5pchNxSuLOSJBoGXHKUQFDV-lzNmqzICd8VDTMD9e2m_FrNr-9ZyfYcXhHjW5PqjB27VVDVnGKCoc1P4mHPwbyzCTKkAo8lY7r-s2nAZcG79Zl20DmvetYaPXpRGptvH2QC3HzAi6U5dTXMn-YMmsu38PNXUiOE73keXeLZJLXB41wgnKYgm8Lxi_flPjlYFl99UBJWRuGBaNZlGepOqAaOPlKbTDzkKrkg7ZjpQIyuuKoNbKN4Gv7l_EdJyqE-fIGiscK2-tsxOMI780uLoHatcinKKy-a3P6QHIH1Qs1ajn-7YJYnUZJzqzS5m9TtPdGSgxjihYaYn7LIZwdwJ998h-taObRFcP2pVASvd5H-ry8oVBBul0FSA5sBGhuMuhkmnFblplKHWTw5Cev_1zaNojZRfd9SxHb6MzOeJSd4DEDwNKBHVb8H-hX-9Tx2svw8tz0KbzS3lGkda-EVBjayKD9J-EX9lN4psGLRRjkkOJlqEkyph33Iz5Zd7mx71KKRBmtnATs3lgoUVdr-RIE7bKjdE0d1nwnkRhJH6JHXgc4O4aC7q4-6vqMO4Fd6MRS4e3tI4OU9JfhhLAkf8JOq8RChx4hxx9hcpv8e3THVZ0k7-vKtkcS48WR-MStno53tz2Xx8MpJIRbrStRbXOpec3joxTtkbKGYzEcv5ixrSxGS82LD3jxLeaGKmxY13FXtwTtYxXRvcz7v69H6cGIChEYXyCjKm3xNHW5_wJEx8jNzo-REtUVVtxiZOYnJ-tvN7g5ggYIS42RkhaaKqxu87b7Q8XHSIpTV5ldHalrNLU9gAAAAAAAAAAAAAAAA8mNURhO8oUe5hJRP5YI-lrfDsa149UX8nI-_y-v-rdeJ6pZCJJdw7FfWXl_y4BMglMXIcM4is4bFyYK2BR6Kj8slgK'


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


def validate_rc1_release_config(cfg: dict[str, Any]) -> list[str]:
    """Enforce DEC-01 release readiness in non-self-test RC1 gate mode (forbids draft status/version & unpinned SealLink)."""
    errs = speclint.validate_release_config(cfg)
    if cfg.get("status") == "draft":
        errs.append(
            f"RC1 gate refuses draft status (version={cfg.get('version')!r}, status='draft') (DEC-01)"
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
        errs.append("RC1 gate requires seallink_pin.status='pinned' with non-zero 40-hex commit (DEC-01)")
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
    cmd = [sys.executable, str(root / "tools" / "curator_verifier.py"), "--emit-ndjson"]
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

        if "conformance_class" in entry:
            impl_cls = entry["conformance_class"]
            if not isinstance(impl_cls, str) or impl_cls not in VALID_IMPL_CLASSES:
                errors.append(f"{impl_name}: invalid conformance_class {impl_cls!r}")
                impl_cls = None
        else:
            impl_cls = "all"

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

    # D6-HIGH-01: At least one required implementation (e.g., go-curator) MUST cover conformance_class == "all"
    if not any(resolved_classes.get(req_impl) == "all" for req_impl in REQUIRED_IMPLS):
        errors.append(
            "at least one required implementation (go-curator or python-cocoaskills) must cover conformance_class='all' (0% optional-module RC1 coverage forbidden)"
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

    # DEC-01 release-config guard self-tests: ("2.0.0-rc.1", "draft"), "0"*40 commit, placeholder domain, open Core rule
    valid_rc1_cfg: dict[str, Any] = {
        "protocol": "Curator",
        "version": "2.0.0-rc.1",
        "status": "rc",
        "spec_base_url": "https://curator.relux.dev/spec/v2",
        "domain_status": "finalized",
        "seallink_pin": {
            "version": "1.0.0-draft.25",
            "status": "pinned",
            "commit": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        },
    }
    rc1_ok_errs = validate_rc1_release_config(valid_rc1_cfg)
    if rc1_ok_errs:
        print(f"RC1 self-test FAILED: valid rc1 config rejected: {rc1_ok_errs}", file=sys.stderr)
        return 1
    dec01_bad_cfgs: list[tuple[str, dict[str, Any], dict[str, dict[str, str]] | None]] = [
        ("rc1_with_draft_status", {**valid_rc1_cfg, "version": "2.0.0-rc.1", "status": "draft"}, None),
        ("draft_with_rc_status", {**valid_rc1_cfg, "version": "2.0.0-draft.6", "status": "rc"}, None),
        ("all_zero_40hex_commit", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "commit": "0" * 40}}, None),
        ("pending_seallink_pin_in_rc1", {**valid_rc1_cfg, "seallink_pin": {"version": "1.0.0-draft.25", "status": "pending-upstream-draft25", "commit": None}}, None),
        ("placeholder_domain_in_rc1", {**valid_rc1_cfg, "domain_status": "placeholder-pending-oq-001"}, None),
        ("example_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.example/spec/v2"}, None),
        ("open_core_rule_in_rc1", valid_rc1_cfg, {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "open"}}),
    ]
    for label, bcfg, brules in dec01_bad_cfgs:
        r_errs = speclint.validate_release_config(bcfg, rules=brules)
        if not r_errs:
            print(f"RC1 self-test FAILED: DEC-01 fail-open on {label}", file=sys.stderr)
            return 1
    if not validate_rc1_release_config(cfg):
        print("RC1 self-test FAILED: validate_rc1_release_config failed to reject current draft spec-config.json", file=sys.stderr)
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
                "canonical_ndjson_sha256": "11" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": ["os_darwin_only"],
            },
            "python-cocoaskills": {
                "status": "pass",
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

    # Verify strict parser accepts canonical serialization of valid bundle
    parsed_good, parse_err = parse_strict_evidence_bytes(_jcs_bytes(good))
    if parse_err is not None or parsed_good != good:
        print(f"RC1 self-test FAILED: strict parse rejected valid bundle ({parse_err})", file=sys.stderr)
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
                "conformance_class": "core-launch",
                "canonical_ndjson_sha256": "55" * 32,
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

    # DEC-01: non-self-test RC1 gate MUST refuse draft status and unpinned/all-zero SealLink commit
    cfg_errs = validate_rc1_release_config(cfg)
    if cfg_errs:
        for e in cfg_errs:
            print(f"RC1 REFUSE: {e}", file=sys.stderr)
        return 1

    evidence, ev_err = parse_strict_evidence_bytes(args.evidence.read_bytes())
    if ev_err is not None or evidence is None:
        print(f"RC1 REFUSE: evidence fails strict SPEC-01 JSON parsing ({ev_err})", file=sys.stderr)
        return 1

    pinned, pin_err = cv._parse_strict_json(args.pinned_signers.read_bytes(), forbid_null=True)
    if pin_err is not None or pinned is None:
        print(f"RC1 REFUSE: pinned-signers fails strict SPEC-01 JSON parsing ({pin_err})", file=sys.stderr)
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
            print(f"RC1 REFUSE: {e}", file=sys.stderr)
        return 1
    print("verify_rc1_gate OK: RC1 evidence cryptographically admitted")
    return 0


if __name__ == "__main__":
    sys.exit(main())

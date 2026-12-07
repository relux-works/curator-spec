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
import speclint  # noqa: E402

REQUIRED_IMPLS = ("go-curator", "python-cocoaskills")
CLOSED_SKIP_CLASSES = frozenset({"os_darwin_only", "os_windows_only", "hardware_fido_absent"})
PQC_NON_SSH_ALGS = frozenset({
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192s",
    "p256+ml-dsa-65",
})
ALL_MTI_PQ_ALGS = PQC_NON_SSH_ALGS | {"ssh-mldsa44-ed25519"}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Real cryptographic KATs signed with OpenSSL 4.0.3 (ML-DSA-87, ctx="curator-v2:ml-dsa-87")
# and OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") for --self-test.
_SELF_TEST_M87_PK = 'X5wiWTHph0GansQDWDkVSsDVeF0Yg_uCR_8YZ_l5YRpaksWv6BUAwrfHUi7_tphyctc1aNmw8takvhj8brYWZ_b6BezDAgq7oSHb5BJKfii4dDRXT-08DMO4VUb3pRmrv-HNiVjpcCI6b-khr_adfzuAcLCiIYVwu3QT25Jk2LdYFfF1LEJRIdPv8vtbQXfn6bTLUF19nhmDwzu2mPYE2QH-kQf8fHJdFJ0qCaPMIKPKVVpgrOeels5uqncZVY6L2DF6qDqsMv5HDUyK-2cxkTBOktigeCrDnLIfTxwQCBin25WPguJ4nUBQXqITigfGLB93WLOoiX5E_5sbpZEmx88oEQx31dImnxgW8VENyxHRpYIe1BT3ir3-CZrW-DPwMmzrvkRc5ldTSZnlCM3I-ckEaXYVWYKJTDyd6_jTqJbyPRp3x65p1dw7lWZT3S0IdUqkuHbB411r0Ldh6rPFb4e_PaMD3ngXTaDLHbHKoasOz2oedwnPJwBJqizQRxOBI6LNtvCzscH60NU_Wxf-hQXGLLPLJGkLR0bTKzC241Dpu1nPgDA3vpjmOArJSw5EV2GZG8veduPcC281tzVOrlqCxwMOWzgDGve3Diky30uesuGZDpwBEZtaNnQv1FG7Bvlzgz7bXJiMB0XRkCUKVNtsIim1C6qyoPgv6ROY-Lo48CFbuw5uiEn2O_ugMFqx7TJcaqrrGLOsk77Am8CcuJSdlBFXlKlC-2G6EnenK8Cxndk_icPVShKorWwnF7hJcRVvDV1233Q0asnPKSIjsEUj4N6FBof2pipSwqpIt8wmalVAWc9dTJy5I3hvDoaW3ZGOnB456Fyl7bvlm30QUajRCtZQUd_Lvt36k6_yxaktGWgCwtq09QrzJ7QPBNmvjaA7I0Wf7E-_nf051Lr0hnh9zDAGUuYqVOGaq1Q3Phzus4z3pd-J2Ua3xpFDNJdDH7hlWqD4_b1a9ddb_pM0NHSC3rMF4DDe-cFT7PzBLf07SHOYZccy2qjRSydEFoviYHPnoOXt2mg2q9fuw-63KtiXM4aea9Abz1ubmJeJPFWGQRFdkFv4wmqPoDrbf-xyUqUdukLua6wUt7bU0wd9zozWP5NOlAsMCQJcno71SU6Pfhq-IvrmjDpEEHJ5Q4w46SgMzm_qusXI5gjwQud3WM9IaVWXrHEiDcOOJSoszjY9k0uEi6MDH97ylCBGk72_9iRr7OtMZtHGeZ0NsG6xoYGUK4pQan2kV39dzijzQ-eDqsqBusUiU7RW5L16LwNgNf2S5vSeV9SUGAXjOhRh44nrMyxPIi43ex7CHlMeFIRLl7wYf47ha_5oPMhqAFLHt5UqT27OcBJt4TyAoywOlYkjaa7jxo3f7IoOKbv3ihMYyoB1QrWDVH8NLo3My1gqu0F-epiAfAZBmih8ySNY_y2Qeh2OHI-eNaL2dZJlpPIg25Asptx64JkT4M9yJSlZJsP4Owm1Hzm95rehBLFGt82vUGdWgYH6yy5gwNyTHDtC8l45QRlofr-Owh2v28no4R3juY6Ly3VRH58Mo0mhl7kSp4625uQX4rEXIMjTFwOdeTxSkd1YEFTmCb-dO45_3-9GqNyBWMETvcodneRlLPhRAMlHJ1HtbKOv0JdcYLrX9ib8Dz9RIuU7noFZGf3UV32a1jJvrvh5fY2dyTHv1FI5UXT0iDoljw0yxzoL-901iTWmLz7cGqcrdtyJHZSXKYmQLPvYuvs9E3wLj584UTxy3KfLSC0FaMs3vZ2JaxJ6pgAfIKWdQjuetWfCh00H7ZkMsQgA2L7RmrhDvXB1SY-tnkhmdBIIx_g8QZkpJya8tBATVgcaLhtYbth34sybII05ogGSZ_U3SWY1-2RBm50BH-VKydFjXWglh0-sgcoHiVbma3oP6Iz1dUGHZTAA86gj5w1EDLlossGRZkQYPE1neZh_hyKCRHQf-mwEYuOIo6uEes21ntxHanbNgs1UXJsSmqCt_keCvneJZ2_IpgMHHqIaLJq2QWbQ7G6X2S9uBvuOn0yEkM2lHKTQ4QPgbj4lj5hoaJN0Xk95rSAQvFo9qqa2sPysd5Zm1J4kx_fstJ2HBd3eELKtLoKg0pnUEzxJoMrFXc-MjMkl6WCDJ_zOGFDQmrOic3dkdPsVcrHRXAupyy9HQL2lCaVet5DJW99ROytMZ7wV06UPu4iEy5PNBMkkx3poj3i-3XQcwlz59V2MlDIrllXep-XSYyBkkKj4VGfLuDtbvK2bJDuL0u3695Q_6UqfB5eiF4qBwWgyoKRMdUbVKlY6C0YHrq3-1sCanQ3sB2F3Agm0aKg9qgKLNWIw8vvMdf7ZjFXckdSAjMZbngRCt8O7hWD-1J5bBcAuCOs63hXX8QJ_hj7oZatoTOAQg73932MXEBRCPQt7ORBaRcZB1nsZOikEdpA2h2aIEKuItcx4K0wH0TJh2rA6x2gGwZCBzFc6oAkh1wz3TpmiopVKrPz5XeF60XyMbedKoBF7K3rrlQ5SyNn-vM6PsHwVqPTgADKWKCWswHQYSGEsxcJp0Vu1QIcmK5Qv45wnf7bXPpvSxPQjUhLdSsI95HKVVuJC9G-VMExgBDKKk4LY_JV62aF20_7HmNbkOgrprE5NOAbySN97RJMaYZAH_MxnDY2fYFzFvWcXX-Idhx_xQI5VEUXlAyqUxofbGSZIdCPFAqw36nkU-Q5JV5sxHlqbjH-rDqrWPaZKh9WgJpBddJ_8NimfEbPRLuAtPidQdpsZQTjixUFqgP9ytD2tqAgrY1MS5oKQHH4-xvYOZ9MZ9biPxnLWw1GlHvmlXoveD8Md-3ztkFdaI4765trfzgbp_1noo4JJaOZFR_yPoDaAuqPSPO_il9q-OuA1A5tPkWqFYQnLKASW60_fiC6-650k6y6QzIknRIJNbSwaVoZTRZuXdwkN9oI6jKmlj754IeZqLW-8VxFallviJ7V6IdbKCchobZ1r34bLo01nT2HEVM036vIUMuP2f5-Yoy1TESmQnn2HDqsWXj4GUMqwEhXPV-06hqn61rOzkrAidJrjLYLVvjGh5rDCW5Ln960l4o7johuzAKmtrdFKSvMfeLlE_etCq0PpmggRpmRSDAnCuUxohyBaCZGsmGDXsT0bRhpwl4gasJXu07iVpreFknoVEKG-k35b4hJcFgVYMqZj5uNaud5ByiRRl3udAbytQy8PHsG2XZnPvb7Y9zhShBVD65ZkpNrc0mNUXM3LLIED8cQnhn4_czzZCTEd6G9SEUinhmwIHMctEIxl2a8oOfWVXRVKTeax6z_Xa0seFjLXq9mGmyzM-biqrqGV3SI1_XlnXgW5PHgP04MJeCtdOc1jOsfHiK0Cj8Uucw8AenwcXGCw1hxz9PfIObu-LajtY19vTbB2fvy4m-Mvyp-uf5MBTVa2_Bdc3jlSZ-voqHM1j84HUk-KhYkOEmUu'
_SELF_TEST_M87_SIG = 'JXkqiFPewRUuEcBaqYpoljtIlW7NK5WGeM8fYqVrGzEwIWIqF54YmHyJA3QxRQ7WbUPI_wfbJ_opYO97cAJqfkILwaGcS1SMPlBbxEq9MnjRn-k_O1KLcoIQpCSh9h4oPE8MSMlr-KAB4TSIM0vfN8XdKYmzpQ03W3i0mRMbhZ66SJf94ggwVEd0JANXtRRA9AUc-XrHr3V4t9sIc6NPHsW8ibGoyP8jYdo7bTwLZu1jdcgUwtmi7yGdN852V3qfa-2o744Vr3EZz9l0Pm33lmnLp_cPubRUBUGD5F1B_13_A3acUgYsNMlgBN0YmKONAxTYNrpuVmjtRJB0JGJuxkW9KpgeW9Mxl-VnzFlwspTbbbnSFjJZsl27sZNl5IM-xeN9VyicVM91vF5u6mc5v_JLYco157OjydmIYpdir8C9k-A-NmAeEADGHdxZs6pqq-YlbOEkLLpmt93hd8VH2mYAXz0JpnfNK0GEAVtNxxE-f8XEwHuFdFSQBcVCkgSHDRRS0upPWKPWt333ThysvudgexENnfmemxETTumxKbdUE2vLV1eaAYK9z6Xdh8UHobr6s04zCKN3KfMXE2BkaEDQKgRrYP9th4CWwNcGwqmyNr0B11ibwm4MsHg0AV_OAcpFHsVCHxZ9nzDPxXx6tE1rnycKYl_xhsQnmnKbrz1oMNJxfEI2T-P6c53CTVaf2GsClfgLsCR2Ajid5d2KdcJPsjZGNTxQqhK4YTYiCWQx9FXPMjldDvFLAZtHPY5IYGNgQec__N9spPTvew8-C1drg1LvQJhzr49qmA_Xp6nlCjIV4W0g07SO2tTY4zaTveU0eQ26R5KzX-0kmPtWc_NlOaFclxElpcZZPDagCLr3OJkMiVBpj1HFTIW1F_2zUs9yII031J6Vl2Khj_uwNYrfc-PSVxnnEtPNAi405rRk_y9vragR9ChdEX0ZO6FymYRKLDnZmNnh5E7_fk9brwC2UkDDOoj8vpUDLCHoQrZt1EQnSaPrA8Euun8NXOc8IHFL_X1zU8_tGzPG8Tjv6FzBmyI4_o6RJpCNa8uEK9wx7R-9oYxgpjmnsH5U97kl6E-BonEk7eqx1P66r-MHRNMbRng9vAgEfwu4g-TPqQ5HkDhOFlWFhIaPyfwkjTptujBBDtOZcmWC-ZxF_QBaByJThLS1L3nZtnDhDcmZHEETpuLmch8CykQhd-vvQ-VpMutaczFwPpOlg3YOJnkkvdXjPT2faQrKZZp1f-05UxsxiJI8rvpajqIhLLGTYEcP3LrDqxKi_K0UIvtbhuIEaaOw7zTFCSUp94DqosTYM2loyH0njX981WJKWR_5z7V9pgkt79LcsPqoHE2zFBUrX-6q-IIcRAkNzKpnCvm3Pefvs81pG_lN9JyUsAyMashH0CVWiZVXwHMQHSKJVKewNfoWFmXrIdhoR6aYUTdq_-tmDtNF3QoT-pHaSa3nmGOrvi3ihsvcSK4b6fS31tzmGLB7x1ALBjvoxAhFBPfbEBoGRbn5WjWF6oLpa46hramCe0Y74Dn6QCqx6by5BoEgy3mqt1TJdFTIYay5nPRO6O6jLbo3NE2DGitUfDFZHZWCFEefG3jtt0mmEv0I-ZOPlbsfJHWQF-vVQjj2vzq9i4pEuh8tJCBaHo-Jtmx6BpzsV3rrkgRATlHoeWN4-Xm2ZhOZWTwq-WMftvVa_jZj0GsAhMG--bvlETVIMwwEuJsLFI01syYM5ygagZF27n7JZGDgff_wZfNW8I1j4JR0Ye2vz75_WWXJnBR18iTxkRY8OQjd6KPc-IFN_L1hRo8Xl1qQIwWflufzEG8R_JZhEuyKRS_CF-BYx1xIKTf4MG0dAXtAiOYb7N_pyFVFt6rIGVcHZyCV04i3_d51OcRGfQBbPzMYFiiZpMhBIKC4qNrBxjUE8D53Q06yhPk_POZ8-wU04Sg-ZHbb29ffgKdyayV_7I8Vr8SoEwuDx1lkSc0jcTCUcnjX9iB-SUOPnjR1Mo6GPt2QouxFeS7u8SovIf9aZ-dojEaKGc6-Vd6ChfxTNNNiwUzNzQyAD_pIOvSoZYghdmee62g_UoxlgHIJImjPqfR2uQDujlUAQG15EF9L3Y_9TmleDGTWeENlI4W5q-6PGpnXJOYmcb4lFzw7haZ15ZRNnWJiKu7ThVW2viMCvKZgx4afUopgTpVBvgaAfWFHxCsGncEAuYr4V9DX2ySJP3oNNWS3416b2jdHM34at3QD6oRAfKwBo67zFQ3XFoy0iWxfdV5f5Zr1tNmxzwzzuZAmPLjTzDx3IorVi-aYabICdE1O2y78xIf34RdquhKs9FARdWDBtrR2wWKeAGeZDnAVcPHTAT6FuLaX52CqjaMw2mWPkW_6qNa2qXs76Q3Y-i-dv3fss0RGiwkgtYLf2h649k2DucbeSfrXOmpQVRWIppgatRVBZL9jGwPujtJAuRErQ2iBpDHjfdswhmTkxVsOriXLiXXUfIJ3_6Zp8vZQJxAa4JVmNOXtU2rX7HsWunN0fnGPlet9qNgo3ijcw8SxqZoiFm0jBYjnNY-GRPrOHoBnS0kgf0lInNAEpJeVgYSVUUd7QDNiAk3QLgsDRAj0R5siiLcltW6xkkuP1EDP9fTLoHMmcxI3-EKLoeouJa3aMa0PPewe1OwfGYo90nX4dnuZBoaezDArhm7O6orLLANDN_01EvNiYX1FQmQHSSt1IEo6dc8__gFrPeEKhmUMUdGPW0mds3qMS6XR5_zfGn1mr4OZOTyTkYm2ab1MbYkO3rgjjIFUArrCJImJrU6NAoGkLIutFZVmRKMcAJPn-1qC-OpF2Ozjb_22EfAROv67tZ0dNHr--sY6ctKSGf4bvZPPvgIG2DX97bcWRmAGc4ks5Oh3AKHW92DeLuU8fw6Gni-2TT2FbepYrGEYyz3jfhNoa9iOrkydd37IfnaeM7zsGmyYtAgrYcOyfpUPvZGx1R-fTxPf5YFDVzSge14NQXhadLCbQO4Jl8u29oCN_wRoT_9zBbvuYtjrE2hxzjNeKGCWBey7b8KAobPHmTpDRf5-iLshhVOGJrrrQ-5iq4ZaWvxeJpd3bQoVUcoNuWtrZF88eRyBGvG-n9UzBVAGKeeHHIa8ysTnOoqCliMj2AG-Ye348Y1m1ZvEgugoFrLBHx2yoQlRlGeGW3LXuGLv8U0PGWrXbeQlyuxKVX_TU1mfIjMuYvDPEXCwcJJPS7DTtG8otNn972s14v_LeZWtba4iHH_MszEUgPYYbGD39BIKFLlalcr7gqY8MiImcf_71hxeWuq_4kEdEH_IJfrfvAN1iG4eP5R6vaEinLp7lecUX03M7ZO7R2SuoZJ0NjCyDD_FR9jDp4wSM9GWY7o6wUxTCiKlXv55sQany3_CC0fr_XLqx8Okuc5Z5VSXYWhFbBxjj10_eHXa6HOX364XgfrniYtvU7Kfwqcr8wqAs37v6xqtoIH2PJKJMyvtMHubeSpZgWVOzcYcVrTBh_kISaEpcMcosfHB6N25WvR4MAS1n7uDjM_xmVl0Ym16kVAcUOth8vQLLg5EFu70rA7WztBJNgSDsluVf9xUZnSNm7bavveEYQQiwyk4y2zgl8cOSh-OBjHxU4GTy28k-xoD4ZVcPSucJT64JJPo7jwZeg-nbkIe2c5zfxDJYlYcq8ese8HHs1DdZmb2r-fR4r2EmmDEdEn2x4LwUmAP__AycaEQ3Zz2rku3SU1Tr9EyVPXZKdorMSeOBVKIUCGBYI_6YzOldsTMEhtnQLK1DbKQty64sSyGbhPrKs5h07Q2JPfarGmaEDAaSkmf-GaCeJnA0eGg4mgr6DpaYCtTjpoe1_iOr2DYIFlA1T_6Ps1TH1sG6FlY6wWofT144TcafETpII8hBXkI09ntQsokm0B59nNyPhAnM8eHBjMjUbFZP1ALMHw4cwvwHooFlnDk6KTgtDtWOQ63QesnU6DDJ5AkDbKuG5RnkggzyviRQPlb627tiySBL-SEuLLePckqyTadBJ8wo5K2fTDzeSWS--twRaJ9SdxhgjILI8WY9meF4YrcBP8OiaGTMA3WPsikhwyev3KhrJol2fRuv5VhYxPqd_3JDRjQdU8quwFAUN7QqDiz7w0O2rGdqkeV3DPxiodnUX2rgU03NxKcjPr3DxuVW6yauxg9e1aS5AmJ4NvItxdE8V07VCA_ra_mUbpJoqOi5vGSLpIrQdIovAWg6wCaGNmwQIDXM2Xi4p5Iaq89kBVetc8FqdfWxHNGaLUEWwmJ_ZEPKO5RJv9nkSAtuMhf0q3oV8j_0d5K-83NxChDxirGh9pOT3Cac1x362kONIRQLFfiqa0vRd8rESNE1gI22KQBWT5K3hrLacWjr-KUpmlhrTP8MzEtLpwoZQ94Lpu3z6KI0DS7jZmQLtv-JqZFP0JND0bafKxOqFhI-t-FFFRFmQTvfFaof8veXvETbT1lHNHTzrJPHUHqHiPUXDDugMwVwbwrvXB8lkUNLikSz0CrVct64EfK3JlRJjEgtG4vnUP1yzD0oOcR7fowl2yDYASEC8dEDsvjlXp6OoOZlXeDmCYykAEs_VfABuGk4hN5p33uASkgRt3XtC9DM6NaV8gAmFEuB_Jtrhkw1n82v_NWz-TSS2JwahnnFhI_W90Ti3mp_S65WdxQFxwiakSJ3i3_7bhXAeLLq6hQ5NKLf5GV3aB1gTeyEehrGEFC6FDrE1ZNbCl_uKWy1jGtWndDcr8jNonAP4grqKqFCnWzJCe3FoJINdgQr7BYqFYEFwQ6MYt2JJhLk5ePn3stB9MP5oNUnGRDCQibklLwjuKJsm0OTyLvIoaozWw4-4rKaFPhdLnde_93Goe19ADOC6QeXGLZ0ActBk6YLlOHztwqG2wMRDTivTdywUL4dRbY-pJD8ZGzfz1D8aQN_tCf-NNJUW4ctnq_vgXwG0Jpj4LfR47-w1USfefi8auDsNaV1b_oCGt3oSpcJPxvlwgtrVrLXkjiwES4Q7NwdX6qsdy-thafN1TlkUVhYs2mbuqlPKzx0vPx0jptUgXQBs0Tpqkgi0zAwnV5U8yEb31dk76VnW7XRUfT2RRetgp6IDaet--v_1tdq6221lZEW_X_XqrbNlQ6HqWqDSjIeWZYGIQEimt49tlGWhyg5PrjDQEnioXDKCd9r6YagrYIyvtjGpY4Ysx0setM1hrAgNcSWd0X_9L-Kj7Q6t9vFtIoaUooXJTmbEFqnS8WHDJHhbO1FhBqbUwktujiugTxIQLx9jo8-or8373VhFytNrGzMl56VZ6fH-rEG3ycrVyh__YhYpXJxRpvY4FFL8qp7ba3_b6Ffji_a1a4HXV9I42Hyt-HMKBwcENkF9IcNBbsa51pvmw9NMtDvpwKBd4ZTAh9yy7-0YAOgerCKj0cV9VSxWTxvdlooRY9cZl1i3Wmre49NNYprLNp8By5TI2rDkmkL5ae_ED6KsscLKm7KEgoXiFEJ1WBZipiyeu_HRY1AYw1x_dGKxAA_FCywKtvmTIKABjFCnNSmdD18_snCdLN-unA56Ed_Vo5EdpqRaqVIF38G3_7RzbPslt9VNa7jCSfYyI4J5AKCgKUuM2flk1vfFLolGzrNUH_gljftMmCGBqgMQK6Cv7KaJSxI7LRt9RXKpr0hb_HPPSP7TM2WtfKON_wndELMV1iUOTqaALKtuCZh3qCJCCiFSr8VjPDxY8xELi-7yRU5dXbfQHfrNLYIktMI0-0pDsOGqrR0DzU-M_wOrI1IJ0uR8APYlbZHB5Fua8BP7Xx941D3V340cGIJfNDUhyRKfIoBcewCFwtnw-jv32goQqt00otwWHflcNmNARnvvlTGqbcsqOHHuYoTJ2S_cm9Zwp7Bb8iMckrVl2-6tpcRWZtMoaqsNkVoBE4r5IdxLmlQCyT1Zzf8UM7s_7lFLtQAUNbDg11TXyCWDO6xllLaicrr-qHMvIlUmnQN4JvC0CTUbMW1wEhqRVW51Ppwcf19QdFSZ-c64CeQ4vNanof3uPUdjBqVcA7q1PCZ0Qr8rFw9D3UaYakQ5dqwH4_WXR3zuTs-idXWK3C3esPQktSggkLL0FXhZml6AdDamy_xN3o92YvOGKDhq3lXWlxdoy60-EAAAAAAAAAAAAAAAAAAAAAAAAAAAAIDxQdJicuNg'
_SELF_TEST_SSH_PK = 'bnywltkF3-EoGpsVh6P-GxTx6ziQLyWFy_Y5xJTtYP5X5FWmBGM87sV7_jhzd98EKjFa4tDxrKNj_Gu4Z7DsP8KrHe0J-JA-YoGhxQGUf56lrH-g2raOKYoIqwnNzO1O7DlXw6-GSsIClif3RRtRCvl5iwr2KrlhowpUOQAxNxL-xLc6tOpIsWmsPFj_joma8MGWKwvWEKSVfSrJLYxow5ZL7Kvd6viufbhefJXyyrjKs0yF4QLY2-8EIvMQPfdtTbUMpCCncT30l2RSglvR6SAxlpU3lFsNQQItwDVjoC4aPwGHpO4F78lXjixJVu8mbIamn8h4vju-9ckaYPP0a8TIEqwXryP2KaygtzqN4X13EIBdxnZMIUK9-gngjENwhuyvcM9A1TNDJCCZnmEHtM-eKVpWicjyx8fsNSTp6vnxDpei2BKBbGjpmhPZE3rtbKw0fBY-N1E0EXzFCLS08mvPlO_ptzkS3Ct0QiA0XeGSBxZByhoHOS86ldj4MrLbqcd0wLJ_PNwjcooa0-ruLhMHcBMwsMsUXcqr5dvDTunJYgA5oRqc398KQSncQI8-TlWe_FtFrII82p5X6XIzSvYVybnRM5GnJHMVl7TxklIJKV53G4_P6fPzYpCjt_IHEjswfjkQXduzDiIP4g9uDH_nhyc8aspX3uiDWMmToIJaBlGW5NkW68xIvXSUOAfvTvkvedCoMz45qIvLB3wu5cjLgSxajmTosdbTS3s4G7vkNuPcV-EsLbUct0EfsVZuw2grJtICQBBO9C_EBReVOzgRNKAmlxgiKgO1OJhnywyCLTSHX3r-_Tssw-H8gFJNl3xCEgmDSHeVNG-sxXPj15j4eA_7JYCPYCVTf02RbinfQvKf1R3YuJu456YlVh1MfoeNJkoY5tC_WF_RyUCjRQNJ36zqUD378apTQPOw6naFQivWQ4Mni3XU3v55_9hqoImDSl3_AZ0RLZHAsjBTlX_c9OXlLFMix_BuxyvWitKdXzNww4x9y3ySqfOkI9VbUbRZPFXdcbaSTKwqH_FY1oxwRknBzHwLF__a7WcG03J_muAtAItz0Lg9dC5rC3LFK_M8jMvt6vEkHfNMLt_icEq-DH6ylE7RFrUar57_Ss12xwQA7DRINm0SfRpxpjYdop-2dFuxnVwpxgHPUxW7TtbPxg_znjWfGetW5IpSeacUKT2tK388tvcfq_QFsR4JDwW05-Jox5NUkAAcMvgaYZQdU9Kb04vflg0oG9ZOhJSOrGsl0L03pSRaCTMXIDhdrtyN-JalWUk7XV5MPsWkOIrDDMS_NRrxV3DjQuCipBrJvcRO_6glk1v-mrvRjfGj8bMyd39K-OW2CKGJMRI5hxizOuC4XvxJSWaXdp2ZwYIDWdfsj-2vydTuvT-aIaA2motXf3KEMOSgrVrcLFQNzh0H_SNx6cdIqrV8jLnxIgxJzh1s4ptJuMYws_VS4T2M2aBPxQgbUpZq9jEltCsF0nQi0BWgMmit8zw57KoAtJ3xTyZxlWe_Fa07jy72-HbwMlFBMwcMQCmMHLmwk8LVa1VID0RPFyYFTsm-3DGDVqXgFqYAgoblweXuE4TtJuIrun4yjWBVHljmy4qVMxGs7vWR0WwfXb2WNfLJUStREXDkS0yduD_YPTLP5g_rORlfZ4ymiNVLNyBaiztMfi-LGr6B55N7HIAL-aExOhW8Mz5CGSCb_JrEPLFZwscHqm5wNXZszSSGUmKUVLZt7Zj9jhe0u7PeOpOb2VswgaC-aJQbQSHJ8YYZk7lTqbiWdJCj'
_SELF_TEST_SSH_SIG = 'ApGf2BfNPLUhLGlsd6wwcOIOAw_d-8hlIvYHY_TsPiPKPyZ_wtjZtDlnM5kE-S8YgJV31RLNAt6cuSprgymCKa7HLIfnSfPCKSaHVqu_BP46wHqH7gWjP7q28BlgEpirVhPU_tIEWycTgdwRAkAvw-TDfbNYy_KDQ7IhsTf2G3KtvjvEPUbBbulnxU6P0ZrU1w9k6QbeDT1IRiP4Qf2jXpzh2ryqljkA45BMm1-gpyfYs_pWooJBh85EY7ZIvwjNXwyVx8A33_4irPVIEwxSaqez4bLAR02yY0JOXIZgrVkroA_EXgYB9by0XD0K4T6F-KFdmLBmspnbN8Fd12-89e77frDVDCRJWGfP1E9mkhw7QfxHVwsB92g4U5-38RUyV9NUCRLZ1Rc4uS3aiWceW5PtQesYN1qqOzdLKWHAC-8NkQTW9MoTedL8i6jH0TOx7K7kVCAuOQddStsCqjp2VBZuX2HGGckDW_tjwye3sXOhru0QJkg5UYCIM1G30CpgzwHzaMJDkNdOoYHfIXzAtCYBU6CwFLAEe6VG4jChTKnGcVU8YyohOZ678zhAjuJU67pFn7O0nnq41MtskPFutIKMu75tMd7Gflda-Uo9qTJyWxNXgvd9NOfVzWg7vBODCyQyU5aQ31eamlSGo9HrtoI0cE1B8_4EJ3KzDFaUjyY-ksPFloo9RXgaT9y5aJSSG6ujUlhISySgOS_XQrImGEWqPoEPkfL5vBTontO1cvlyyI9Hq2_OFfS_rkN5ZE9-u7HO3Ygx2mcvnfms44RUTODvDTPNo7eJFL6BSRchyf_l64e69f7VjdSM-WSZJVpEVBEtVxE7cJ1lERN14plRxvAIvqAKPlR_JZCRuVmSgIGtMcn3glRs-wLB7pyjFbepTzbhlmpzrp_HhVFtfoPqdhcoR94r5WO_uMOqwK21IvkNDRoe6xnxp812j6_hJY1tBB_TNNehc5ZDlx5QLTSZldcs98G-N3K5NRs4KtV0zB7_wBIsvy8ctTWdcNEkTm3Ahf5NcVDehWu_NAJrvBCkFq6NqseLM8Z1Eq_9o_LFVOb1-6-TxEVgeBU1XB6racaPjFXhYmvPbmPYgaTe6p_zN9UPrLW6NzVZjT_K9nHd0KC-07VmU3JaEk6wsQxFWAXHXAnLWogj7D9mKiTOZiQg79EwOxVXnRtEX695NmrIfh0bWuDnm01MC9Zv7bwtP2UBEag65_XdGLv99NkFGajcU5eaWOS8VNS4z1Vlqw0K2YN6Pj3eY12sOLqpTyNl_DrNDcVbgOZ1m02r4tALJTKqtn6JnJVqGzHoxyf8tU0Sio0ObXSvQ7xsDl0onv5TAhz3HAtbmxiYagpGOMhPHpkTxKL2eV8BHLL3hvPrkjvmjbIO5LhiNigd3Mfq5s8LlS6CchRkFT0dBNmE3yrKrRfiTKIzfrsSe3D_1eUFYF8IyhQzKJvn1QskU_qlv6dWuMbrVMmSPIlc0rS-tVpXBjJ9PhNvITDnE2JM_Fhaua7a5IteLaNxRXEEfjjQN79h_XIwTCF7pQ8qSnZcON0okmkjLMXzzN7aIIZIPVS9nqia97T664NAlreKaCvYemVQBhLX_-AKL1xpb5x_dYPYLBEYFpaj9LDtdfSeLYx-G7XpJDIl7nQ4ax2ODsSL8ZwXMJ6gue50HynDI6iWUaAgFR1InPQA1yZmRlFnALS1fOVe09wzrqi5rTY99JBhDEskw4q7WWPztNElyo1Q9j9ZA_hrjhqCNCXGqSlCe--sTIrrMTTlu343IhKU99SixHblMuG1Czk9p7pcgdx8pRzMs22WvggkjsTJLpUGpCZfUcpiV3IukG-tM1reWywvCohDhAhs6AoWmXyhIpFlmTqoFeOV8sASkTeDgPu2HXYcb1pRffoWoPbx4-OpPffpdxeuChE6BgVWIVmTLaLADj8bZxrsaFdz2dxtnGuaTeLIYeCpOVh4XnIUIzxQ4oXzz2Qt4EIRd05OzL8jZcpyvP1vi72g374Ty1zsILKg_w7ODdc9iURC58NQyMs_q2imL1sIbC_bZa786sE6MBe10D-t7kzpS_UBi-m8W6H9ZZcRFjN1rwqPevZesp8hfFFUY0OCblnqCCp2wGSnHFebiI_7OOY7Ep5C_6cgDzM1hgr6tNHbNqaaGPtUHiQdehcfBED22NdVhZYcVO0qX57KX8UEpGLhDe_ixqxYr0NVlVRkl6JZLToInbKyybCvM7cFBY93Y_PNw2KPucc9W49NAoLumRldobndrKOKVEnWcfNPDWnWWcdFFdESp3IOkADki1Wv_0YEICEQdC0LiPzvEfx93wthsxokHcV3Vtm7pclTsPbaCaPSHbDkfqmySHv0RbqODi0xsyYmHzQ0Kj8IWnkJpc22HE2JK57NoHstibRl2LjZZl3bYzr9sChVn2ejwucAtrByY0jYAB8BI0F-ZFQlUjk205bHXLeEyMLQQUo9pL45neDRnyxkEmXrMAgOIyKZI-ewx6aifyQKxQOf4SCA-_0wza0hq9dqz56b5cxBOy00T7Mt6bdLCwgEdVu7hAIaQbwIABMAofsWd1LuqZlZB19KByaQmrnED9lN-hNbQmwof88GGc_phrLwblcoolagG7ZFWmL1Wf0JKcT7ngIPI-m7Y3kgMo-aNGEEquPUaYXY8FwVuAgGfdSmFH33NrVEF306PJlvRScW5_RJJu3jRqQKloeAYegIKlol2t2qayeNf8nO1DS1LMZSDP5SQ86Tb41-ldYrI98SVJcZBrS2CCfOF75T3YKtTB0mCtumBTw58DfEPRUtfJviWghFesMwnVCegpmmUJi2z9SGRwSod7gvKYhbp4idzi4IRIbuOWTCu3QKffrDhpw77kcn4NcTzU8xUeX3lVoPL-RC2vQtCpGP-ErhYeIzdz7tHn4bC2GbvqMCtJRUzD2Vh5TXdkYtRabhA10Ly89h9a03y6m8vOhH0ei3y4dV2BGcXVC3sExUZn31hu0YWgfovix11pmCmEpql1FoJsQAAawF3PgdKBFH6WKesotTFcz05E_QRc0MjvCs27KI22i72NCGKLC6-ULEKfAUBQbW-8BIbD60tsOdDb0KZAdLYTz7p6Bh7Fk5cAkDEhMWLj5ZXmV8foWYo8voEjJJXW50dXt9goSXrbu-y93xJykqLT1DV1lmbW-Ji42nu8XP2_YGGRobIUVQWW2AnaClrrLH2uXm6_Dx-AAAABAiNk0s65ifW5pvTgMjrZv54D8oikBcNG96rI9XVUjAwGWUQ8Q1ZrlzeBqJGVq_b1WTptyy4CLD9RWlvObRzVjQ_NUG'


def _jcs_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _evidence_digest(evidence: dict[str, Any]) -> bytes:
    body = {k: v for k, v in evidence.items() if k != "attestations"}
    return pqc.h_tag("curator-rc1-evidence/2", _jcs_bytes(body))


def compute_vectors_tree_sha256(root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for p in sorted((root / "vectors").glob("*.json")):
        rel = p.relative_to(root).as_posix()
        h.update(rel.encode("utf-8") + b"\x00" + hashlib.sha256(p.read_bytes()).hexdigest().encode("ascii") + b"\n")
    return h.hexdigest()


def compute_canonical_ndjson_sha256(root: Path = ROOT) -> str:
    proc = subprocess.run(
        [sys.executable, str(root / "tools" / "curator_verifier.py"), "--emit-ndjson"],
        cwd=str(root),
        check=True,
        capture_output=True,
    )
    return hashlib.sha256(proc.stdout).hexdigest()


def evaluate_rc1_evidence(
    evidence: dict[str, Any],
    *,
    expected_normative_sha: str,
    expected_vectors_sha: str,
    expected_ndjson_sha: str,
    min_diff_scenarios: int,
    pinned_signers: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Return list of fail-closed errors (empty list == ADMIT)."""
    errors: list[str] = []

    if evidence.get("type") != "curator-rc1-evidence/2":
        errors.append(f"invalid evidence type {evidence.get('type')!r}")
    if evidence.get("normative_tree_sha256") != expected_normative_sha:
        errors.append("normative_tree_sha256 mismatch with current normative corpus")
    if evidence.get("vectors_tree_sha256") != expected_vectors_sha:
        errors.append("vectors_tree_sha256 mismatch with current vectors/*.json")
    if evidence.get("canonical_ndjson_sha256") != expected_ndjson_sha:
        errors.append("canonical_ndjson_sha256 mismatch with reference verifier")
    diff_sha = evidence.get("differential_digest_sha256")
    if not isinstance(diff_sha, str) or not HEX64_RE.match(diff_sha):
        errors.append("missing or malformed differential_digest_sha256 (must be 64 lowercase hex)")

    impls = evidence.get("implementations")
    if not isinstance(impls, dict):
        errors.append("missing implementations map")
        return errors

    for req_impl in REQUIRED_IMPLS:
        entry = impls.get(req_impl)
        if not isinstance(entry, dict):
            errors.append(f"missing required independent implementation evidence: {req_impl}")
            continue
        if entry.get("status") != "pass":
            errors.append(f"{req_impl}: status={entry.get('status')!r} (must be 'pass'; fail/unknown/incomplete refused)")
        if entry.get("canonical_ndjson_sha256") != expected_ndjson_sha:
            errors.append(f"{req_impl}: canonical_ndjson_sha256 diverges from reference verifier")
        if int(entry.get("differential_scenarios_passed", 0)) < min_diff_scenarios:
            errors.append(
                f"{req_impl}: differential_scenarios_passed={entry.get('differential_scenarios_passed')} < {min_diff_scenarios}"
            )
        if entry.get("crossover_relay_status") != "pass":
            errors.append(f"{req_impl}: crossover_relay_status={entry.get('crossover_relay_status')!r} != 'pass'")
        for skip in entry.get("platform_skips", []):
            if skip not in CLOSED_SKIP_CLASSES:
                errors.append(f"{req_impl}: unregistered skip class {skip!r} (outside closed skip registry)")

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
    live_ndjson = compute_canonical_ndjson_sha256(ROOT)
    for label, digest in (("normative", live_norm), ("vectors", live_vec), ("ndjson", live_ndjson)):
        if not HEX64_RE.match(digest):
            print(f"RC1 self-test FAILED: live {label} hash invalid: {digest!r}", file=sys.stderr)
            return 1
    min_diff = max(1, int(floor.get("floors", {}).get("min_differential_scenarios", 15)))

    test_pins: dict[str, dict[str, str]] = {
        "relux-release-pqc": {"alg": "ml-dsa-87", "pubkey": _SELF_TEST_M87_PK},
        "relux-release-ssh": {"alg": "ssh-mldsa44-ed25519", "pubkey": _SELF_TEST_SSH_PK},
    }

    good: dict[str, Any] = {
        "type": "curator-rc1-evidence/2",
        "version": "2.0.0-draft.4",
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

    errs = evaluate_rc1_evidence(
        good,
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        min_diff_scenarios=min_diff,
        pinned_signers=test_pins,
    )
    if errs:
        print(f"RC1 self-test FAILED on real-PQC valid bundle: {errs}", file=sys.stderr)
        return 1

    dummy_m87 = pqc.b64url_encode(b"\xaa" * 4627)
    bad_cases: list[tuple[str, dict[str, Any]]] = [
        ("stale_normative_sha", {**good, "normative_tree_sha256": "ff" * 32}),
        ("ndjson_mismatch", {**good, "canonical_ndjson_sha256": "ee" * 32}),
        (
            "unknown_impl_status",
            {
                **good,
                "implementations": {
                    **good["implementations"],
                    "go-curator": {**good["implementations"]["go-curator"], "status": "unknown"},
                },
            },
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
        ),
        ("single_impl_only", {**good, "implementations": {"go-curator": good["implementations"]["go-curator"]}}),
        ("missing_pqc_attestation", {**good, "attestations": [good["attestations"][1]]}),
        ("m87_one_bit_flip", {**good, "attestations": [{"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig": _flip_b64url_bit(_SELF_TEST_M87_SIG)}, good["attestations"][1]]}),
        ("ssh_one_bit_flip", {**good, "attestations": [good["attestations"][0], {"signer_id": "relux-release-ssh", "alg": "ssh-mldsa44-ed25519", "sig": _flip_b64url_bit(_SELF_TEST_SSH_SIG)}]}),
        ("dummy_bytes_m87_sig", {**good, "attestations": [{"signer_id": "relux-release-pqc", "alg": "ml-dsa-87", "sig": dummy_m87}, good["attestations"][1]]}),
        ("unpinned_signer_id", {**good, "attestations": [{"signer_id": "rogue-signer", "alg": "ml-dsa-87", "sig": _SELF_TEST_M87_SIG}, good["attestations"][1]]}),
        ("non_hex_diff_digest", {**good, "differential_digest_sha256": "zz" * 32}),
    ]
    for name, bad in bad_cases:
        berrs = evaluate_rc1_evidence(
            bad,
            expected_normative_sha="22" * 32,
            expected_vectors_sha="33" * 32,
            expected_ndjson_sha="11" * 32,
            min_diff_scenarios=min_diff,
            pinned_signers=test_pins,
        )
        if not berrs:
            print(f"RC1 self-test FAILED: fail-open on negative case {name}", file=sys.stderr)
            return 1

    if not evaluate_rc1_evidence(
        good,
        expected_normative_sha="22" * 32,
        expected_vectors_sha="33" * 32,
        expected_ndjson_sha="11" * 32,
        min_diff_scenarios=min_diff,
        pinned_signers=None,
    ):
        print("RC1 self-test FAILED: fail-open when pinned_signers is omitted", file=sys.stderr)
        return 1

    print(
        f"verify_rc1_gate --self-test OK: 1 real-crypto (ML-DSA-87 + ssh-mldsa44-ed25519) admit + {len(bad_cases) + 1} fail-closed refusals verified "
        f"(live normative={live_norm[:16]}..., live ndjson={live_ndjson[:16]}...)"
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
    evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    pinned = json.loads(args.pinned_signers.read_text(encoding="utf-8"))
    errs = evaluate_rc1_evidence(
        evidence,
        expected_normative_sha=speclint.compute_normative_tree_sha256(cfg),
        expected_vectors_sha=compute_vectors_tree_sha256(ROOT),
        expected_ndjson_sha=compute_canonical_ndjson_sha256(ROOT),
        min_diff_scenarios=int(floor.get("floors", {}).get("min_differential_scenarios", 15)),
        pinned_signers=pinned if isinstance(pinned, dict) else None,
    )
    if errs:
        for e in errs:
            print(f"RC1 REFUSE: {e}", file=sys.stderr)
        return 1
    print("verify_rc1_gate OK: RC1 evidence cryptographically admitted")
    return 0


if __name__ == "__main__":
    sys.exit(main())

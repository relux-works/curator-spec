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
# and OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") for 2.0.0-draft.7 --self-test.
_SELF_TEST_M87_PK = 'q-3esBSUlb7k6YVz9Ayw0cPp7B-7DlI8ytrCXDNq2SWceCyNjbfC8wJj2pep7LuHXDjqdinawdhB3IL1jTdYmADrvqR7hIe_i1QEHwFT_SDmWDUK7SAT0GMXCj34Z5Z_pJFfrqjHk0wPJ6dVQiMzi-dYZNxmQF4xQc7T4sgiTe-xkZDsQiDFAmftr78CZyH4Kz4w1iF6ZKSpnEiQntn7RFjjgBq_QQU8xo8aB9eQPspQtniMvII2c5YjO68E6Bxobh9uGN4FGpaGVkuXGuwdwzHRbv6umBUN14tcbcGas45GlBfrCkB1ScxkbSyHaSeIhU82fCrdbXmSqT1LvwOBJUVZ5n1P-Y1ZY1jZJm-ryjIytGwJwdKOq5VfV-O2EJtvH7H0sOWRDs2qj97U2SmQvM7NW6ePN59Pft2o-85Cqo5rScOCzChJjvmMyHnfhBciPEHixpf7b1ViU4eBW_DCKOHo25eHIpDth6L2WfTTOMBTkqRDoeQ5u4wE5R8iQLhInZrEFa-Jb9XdoUemXUbNcx2oZfiGKHq7bdFxExvhmOS_pZR-6SPfU5iY6EPC9BK9pAyz7SghsnWfnuo9XmrGP94ixijIWsI6MjcSfBw7LKcuUstKdn22f_22n4rXpMWVF0lLQFV6ne_9HWYyBTW8JFWVAnaTbU56BJy_OBfueaNI839wEn3VkBOpW5m4ujG6z7L8flq0VvNHL8J8QXKlgO8DRsahypnT7ejKVrnUPfyHM9UsBpwJDYQ7QgCf75JwqYlFE2TSb4Izb6HOC1AD03wCwzlRtikS_j_6dZtAKFqzhr5uoOElwQ0YxK2LdIZEc6vBnkJJfQwgbPUy84rqiKncPYN8nQAX2YWLtAgcgzkzReWJS8Xv2D_TCaY-K7YFKIOPlb37pAPVEGjutBOBBBNvxtREd_fxYXJHrrgUvC2zPVuWt6yP5LHEjjyy3GNKNMxoOXQ5dsGGJ1BGHeAAlO6thvdW4JO2a8ph4xnIgz_ScbMz2B2EeNfwaoYxjVe0mmqokB6fWSJmcG5fMPtao0rMkGGz-qEaG3yBHiWchcbEf8xslsbw5F8otnW_4c1Gya5TTjUSS9Gob999FaUJnf0kOsrV1R4zp9dOSy1nRrKH3f2EP-hpQgbyBH3MsI5xPOD12z2aDDALFtdeMBn5UhtzdgA5p-NYgKb6JDq6Y-edjOoaad7ku1pW5uo-63oMRR1gNt2Bae57fMcIB6fKkRIlonmXYa1cYC1zVQQPQinG3-XjjD_f1JXDrrUHi_Tr7nr9iNmQQ96NBNbRkEW4sxEqJAqU7exjWg2a_Vxv2g2TOxexfq49gckcuyzDEfRzwe6vlRaJWEJX5I0VGxiJGYhIQeuZ1mH96_VxP1A7FH0IB3ly716_5oZOvwngx6gT0LQmxfxpr5onduskHFo1Beia7lcOUa-E6VZuLaGUrLbnnBTIMO7s3I8Z2sG97AVJvoF3KBLEBNBCrgv721zBMd21qmp7WNwD3ds74sxyhk8E9BjHfuQ-kjQvuKWicPK-fyVPJbBV-mBEQlmGTyuwjAJeUn3me_G4cR6lmY_ENhh--4UDnwfmr0fOWtCaVgypYXmwd0m1Whm9Gu4EpHKc3zWRni-jLbwYDKi-KPPF-pfphGmvg4NuwxCfMJJf1TdWPNJoiUysx2JopsuNz-nIfD1R2E3IxeaW5rlsmJU1GQti9OXnLBffYZCguVF_392iVheyCj3ttV2LEP_0H9LWJ10cQjbdnI9-7djgbzKXyNLyNzyGTZT2QmHc2qVn2kTrOBGl2SNRzA6MxxU3s3DNT9-dCvpXCgMNVSyLpKyFt9IfP-_a96Sb0sBGx5_2WDyFjLWZrNbCOUCIQYNDzQdqrMC40RK_jw2gXOiesJSK-lRU17CLegrdwjDsvvRXiJYRZEihCsRjk-tsbp-xsZ6hm5obdhd8RptD_JlQ_iMXmnnBEeHw7fUAKb61n_Bg8WbZXWtXBLKkufkLiHWgkcwPzCr3QZw8MZuiL4SBkYBOqJcvsg8-fc27HM3CDvFe3lbA520NTsd-aO9MjqPPUnRZXNHWJnpK8yr76zNvu8rCaxUJTl8hV3RPIclmAyTrSUqLLGMEXRzEeVvzFsGET-Mklbgd7xBnx0WUN_NrBUIYg89zdS7C8Hr3abSHj_krjiPr2upGO6w9-WkXyVLvJFlPHSAl0xj1ylzj5EAzm9TZNda4OzjEzLEYXCBINXG8RMQ-tBaPLwgtlDHa_wB9XDCSHZvnLCt7dyNnWx6rGilYgS0ckqrjwk9FbK34DmlJvzPsRTjGI80tmsEBSAAtdOcT5GMaW2Dt4hbUotzpSVyASaFlXp_SNDYHb8jMRRAsgwpkKNwYhWT6DHs69_NkRvhxeXJrUUF9YN6rWakN6QRFD2Pvipg0G5GM7F3_SkQbJW2hCuqkYKOD9n41wLx4eTZzz6WJRpIztIJk_bDltYqSozppEyr8ZPjyWaS4pb1t6vWjayfVK96GhfSenNo4a2nQDvg3RXCUTPlxUY7Ko_1teI6yzHkhNWIBrGe9clO_cuC6d6tI2D03BnBqk0FGj8c9qZmjyFCKiy9VWCu59vS-WLUjIPJrOqYWmerD-JX0vTD_pauQRD9r_Vxmw6DH-1Cgv_rdhuXFkaieZXfAHME_GKh3S-Kci_deGP_WLQyo0rKAtfk4rrcPnPtDViuzCszGYX7tyh_lUJIjFvKhevGmII-io4cB5kS94KVLKhO8apCwnFG4yeNu2nmr2xFOKlciuCSlJqZVgKxPN8A7cLvYHZdH79ShXPEkEcstNuzEBPwKTVQhkFhr1reZsDJuH4UMs9pguBEwheb2jUhbppyxMlIRpQvPa4PJofT-aXrB_k7VhMdRbCkfrnLyDAHUyNeHwj9UcVpSB9MuZ0KEXSaCNyb_sPHvK_eFrIkeEnmLJIo_BmrdqB-7230PauAWG-ISAjW2Twl0q3aD42osPvjop1LY6kN-EXr4AqDOhdqeiMxqrmdk6w_IkYiW844bUIyC3zSwsNWxfWafT8TBLgI_0EhCB1sF9bOLoLYszrTnlJH4lnOWx_DqsvYgGvA3vI0vIY-9uw8TeiV2ByiTcaSTDF4YnPTiIn-lJj2j5uOTJerv2mPHNQhTMISNboype7ebT_kW9LgVPYPGvxD10ckk8Tsm5S20lBzONtRzqBjMMmifPSiDTrwh-k1SzbPsingevI_s3ls-79b5XfpX-SZB4mm5QUlMR9G9_wiIiDgXxBb0LjXxtW3XXHfCBuYG4SKuOrUjhMGHsYBBif_25_G3wIaLGYeVBAicwS85fxpIMNR--oEFv5bR0z2KSSttkdk3QBdd7h9-DduOF6IQgP1mA2-arz6bK0LL7cmZSzz0R0IwJqjpTEWg3FVjkn28TcOf9KI_NgxPUxZCreXd13NCUx2GMaQTgQRsfsDjxAwLWz1b'
_SELF_TEST_M87_SIG = 'TOaYIePdECvvExewJalSTytbRxdofFAjCfMg3qJ2DphoOPBtlI5QTC-h-wHF9pPRjrgKDh8NpRPdYvq3MLijRZZ7iIItktUA3n2uDxsNraDFN64ANWSFJR3YRxt7MmW7acF4XPcwG-cpUGj3MGGiWy6gYeXCKlLCcH-BF1d9hifjWZcVLOYvZjTnBWlyKIcOhGZHJGiGfG5RQjJpaBz4MEj9o0RSCMbEQiTpypYtTmmNS-NxusvSezWB_1d2naNl4734Vhvbct8TkHho7HIOg3a5qP9_fbI3mhmscWJhq2mDKLqs_aiA-Y5nmd-1XHIaaWca5OIpGdyJ4wdMU-ChYYh2bJrjIFlYvZqm_tYwZeu2y8v7cEx9wBVJnnzRtdXhpTB_sn1RkLaFmxoLtBOspNbmLtB3cIJxDpvwojSbfXurZLPxt_wqeJ3CIPbDjYLmhi3m2zbix-tE0ejsu5vRrZdcfmGzoysPHYr-YDBxyXy7eKnGgJmAVJ0upFOYoH_hR6SeyjbSutvygQSbwaET5crup8tlrNLGyLEi01u0sC55mdRtqgwnwQ9Hlj-Zu0L1m9fllnJlPLPav-jqo5qVtnl03CY75J5RkJpvg5LNnLsA14ICQMJMv0HKSzuYeUQhZq22QP0RB_raZOOuZn0wcNTAeprxblKFSHWqYvWRzasYBYpG-8MppGgLtfm3-pV2TghF5rvH4z_Zk2s1E508z_RXi9OTAirmj269kw02oGpZM7vqht53rcAOt6KigyQDfP_WMERreSCYuhSJAl0RY9KAjstiZjEvjYYK12PQVlOiKH0gawdIfgIU2qsVqy8MtxauseHyTDIOol1EzWrLD_kZDh03pnNo6H1grw0_e8UoP7PCEuPg0V3Yhgts_wvJJq_IcLs_TnFvZCBZ9cfewyh1Q3VfCSqS7IxWgxEGfr5HIjybLQz5_dBqwIbHGRzU2sNr9ApMlEj_-hUS038QjmXsxlobsDdJb9i2NR9_gZZKuMsob1JiBnfhURzg_IrqpuCj9xziBQ18iWqU6X2x5zQ_I9aEn5eTnbpcPvLf0STIMM4GKlajqQcqyans-xPRsnDs7pTXS3NN3SjrLvlqYj-3MS_N6kBuKENzjE7gjuHQn5cqLuVkrAOpfb345DzC13CLwONDhNbSaTmd_7nMhdspjafU3oaSVUfSqRNwQqxU0or9oku1t1IGcRyOi6YBdUzES2dXzRBpy7TDtwadmCPlCkVdySqL9cqyBj-xicpgR7gbxVUKp0MsXAKpJmpQHUX5vnxuwIfapNZow5_MbhGdVZ1rPcqCtnOjs5QcYu7in3Jqkw9bYGMgCWkAVNf4VK6LHbBu-ffw4pWQLFzqfoUMyJbLpIGTQbTBkHmnXVBUQHJyTVUQUgoCzu_pcz1qy-NkVZufdqIvCYyepR0LKpMfOdbthl-jN-dXW9xvCoiw1LwiIYpREFJOIExOkKrVhAMZKnIM4US9old6xpF4E1P0VAAgwybZH4S9UHVzuqg_7BdrKFSy31ymdKsRkDuAxDLOYsRjm4eHSaF13tqS59QMI1HX3HJM46u4dNcF07qeWD3h05FaG7_Blog6ZsR9RMW8gkfdJvvX_Ycsio9e9Inc3YEQOQzHl3JniLvonY3PSdXHYSbdNi_z4XHht9thAYKon70SBi3ySiOdLmPIAyV62gmB1Qj8le7qbwkQymQCrDjRzMkg3p8xhRXNNismFfQNOHeCsOW7AJB-jkhxSvHuVlzgjg4ms6eMB104LQtDK_HS1kmV7CYIQ0v5PwMoD5r3pt8WoMebsV3uPWZa7HXV6uSZ4m5CTLT8P8sAdJJEOxHENqYEZ6T3r7MbiVOdSQhi-I8H6mqo0c8591e5HAP2vX-OfvIvewreJp-iSulO-YfL3-nS7RsXuPiHHdND2RS9ImqpAvLOqEW_12yVQF-lCt6zN9NVQQu6IkCYHRqL4CRKeUhlGJyaWQnJvCVrJQ8ein_UFP58GMU-K_6Kem1DsJm2HKr98E5bftcC2uAixQON8QKu9erIpW8wvc9dZHctNYVD1IV3cXopAIDDEgpO9w3p0ZiNowagTRtB6RcBtfRDF7oz0l6Lp3WdC0xrRUif3dBIY-hC9oRaX0V-4TbH2GUu7H9OuokwW4KRahxrFNnuIA58Kr6QA48_W8DFL4RIOMIaKDNy_g4C0XRIYc_NX3KDX8-5T2fBjEs9vAgZsmWh5Bius9u2D1N5B4nlKdK1457AZxZeU6uXEnQhwXreg3kT_IGccFmzjLVfdTSCMjU3rYim0pdGw2IFmXbsK8ljWmspHCx1I9B2rK53V7_6NtjmGFaro8jcG7DCKspjza7QcKf2gCxG4DlKGN6S5HyDMvjTvcw6T0sJu0l3A_yNt1eR3oIE1dM-OCpqZzcVhg9Mp4S0RMgkbfr_mAIHXmzsTeSGYg5UFv2eA41_6hGBoUYJ0RAdNaUdP7GOWOQodcOXrwOkn7fj_rmhCp5bZ63jsFRw_0bxgp-8xNkqVDJVpFcCVGeDosuYNtv22ltncCOGPS3UloHPsndcj9DssQPx2rvFvf1TCExQp8g_-4ClXXrWRGbcDvJHB5uDDMWDe2CC9lbPxSMIMPwyQkPKeWlpaGUiXN_T1zLWdHuMSCI1LVZJ3vJRsI8u5CRf1idh4JSiWiB6NuuZDwm0RNPaMp0_tPpiGp35fCYmAMu2PNiUsmXHI3d7CUcjRu7g5k5vOmag1rho5o6K3Utsg_w81oclU6wgFUDjq595I0cDoKwwYPvNsBly0vvMt0rzmjB1R9VhwDVe2emasgLxoH5Yc404b_-O7DjfOcV9ojP7aAs1xwU_TqPCx9tP490e6iF2Twjrb21-FJM1IcoSd8APYqZdIwTaOc6UCxLqxhct2oRi7jZNodc0pO9Aum3Rlu5WcyT26_7aaOCVkZdlc8RIwHTtulPRKxIX30GmhNJOTERggj0DspIXFAeVrTVtuCCi4PdRCRkq4eqeTxtx5FH-r-sV7j9LFlCSIE98tQKUbTfiXYQl_7IS585wvDrZ6cbp7v8oM4dYqizaZR9OdIyZTr3wGgLUIBctCWwmbQfs6EzyG3A-fQVKDeskoTkUyDpco7AP2E0lzN6_yWZltXld0h6N2hYnuw3OX7mtfc_DLYumCw92UA2QIVfMnfPPovQj0NegUTTSBqrNsqWonxzxs7Uj6C3ejARWXSPZisNWthqRFRj15mClXxhn8UYrMZe_0OILiJHJWv1yQXhv5Sdyd_lrTOtY4T9Kla5Ne1shqoNCMggVMVDqv-vYdXessnPsHKwzuwLUkUOjoMCqFx3RH8f_MkHxwZmhld2XxLGZ5Ndaqeby-LcIRcdsMaXhCDJPAhI2QeFv6chtA_fmKyxEBKAEaoN0vSA3zekrr2V1iX0FNm8QccZicky6cvPVJcn0PuQRIRsZ_NBxeJhj4o8OymP1kljAfHfE4rPzSjaUfCUMjhTbE0LUzsdNECbf7QDnf6_CLrI71BkPXpSgXMpJ0cS1ZegO9TUOJ6-vZ1nqYWFulTEghptNuuBzP8hylzMjcMysFxFLKsyXiSvgq0BXDcQOUSkLLOP62Udv5WG5I-zvcT8w5dmRxtUGjvV1wIrYQw9QSejNM35FpKuaWP0PQ7d7sHwhHw4jyvtlTqvOMWSX0R2AA_wJpx2BgkOF3FOqIXW3ZB-O-ZCPewJcl-o0DR4Sx2g8VYdg36dOvVCYEmM9nrEc9p0-Z0YBpcHjB6IkVPpXgZPKEBQb4BhhvLXAIQPk-_24BIYZC39XiDmUi9EhJWKWPjJrCg3vJgq17QWCqHvmWFLmq7htnNrB1VQpSnT5J-cDqlsfIzeAoL2PWNvaevfYUDh6eiRsk5u_6sfrww3VUsxUECZqC5gsb2txQM53VC-136kncdA5G440e14l4Hsa9txSYBtijm_k-L1Qr44DSE5JuR6HoZ7a-jPFbICXLW0EDa3ufZfgp8sriQf2_uDwgNI3_0nH2B84YrTF4VcERK0OC_loP9Mvx9dYBAbAEYtvTSAz7p_DJaw9YMfrC_5D2UNQX6e_tn57Huq2SEeiAw5sRZ1KZsWyMnmEUxOUN5df3EzwCH7WP_PfI53rvTtKgZbOK6GgJSH5zsX52YpcSi5nRLmjC-bzNWQeDyMf7zsK_VvmRGcYfjYEKi8fliQaSk_MGEGqdK2XNkP_akdEpKtqwdv8nYhteIuCNISDuQjpJD7YzBxz7wMAqxN94H78OicK-EJS4RHoGR7vk3fgmo63ALLhnhn2ct0jkkBpdnhuloglAOq_epZhuduvPYK1lEHNKbjeiOTGNLLZ6qxmgvL4DQyPmIJ-5cOWil3kFeKC0BY1PuMNprszxy2vTXm3RrFywMLhs3Ydl3nJlENXfl83lCb1ONSwIb5RSj7JzHxyqxkJLxkm0HZWpLVELfd6imq78kYEyVzYukosyBdXCIWzL87d76n6i2jv_mXJDa3Pv4fwMBE0JhB7pw0UPuDeiCj1_iYVDMYaGnacoVDHpnY49wb0_NOHQaHPHrLkJX53RDjf-NFQLjMJqpL6i9S-45T1Y5S8s_JG2kIxYyrfexn2U_wbNob8Mdw-FpiTbpPBMasRyYB16jQG7SWb-tEXUiiYFn140HcJR0eRlvZ_yEjxMtBAFobvVCTUA1MdvaMe5Jo_y4DgqKMOaiSkcHOXmeE0j4Qnz52AbXqZ6FuvTW80ZSbyoFbf6wSyY1b4qcWQ4RWcIotNmF0MFYlmG70zyEtt6lXEP24DCc-dQJ1m1m_FrB0Za41YCHH3d2eXjkNkg8R0PovfyODTMJmdG4pyhowCk19lFizGFou1E3J7ILPnCPgILK1GvtRmdzf5p2NSYXKp5aUTqegJqFLIL9etfP2J74IHXlO8s8CP78EEEvaJvx20tvNIaNVu_9odWi2xHm1bRV5zJUehucRl3PknVmtYhZWggL46yyorI0R0VlUIx-nDcnbGIcw1oiVEJ7oeEh-TmZ51MfGMr1rLSgzKOHi0E8JlmYn4E6k0wVjnq4AmsTAF5wNPksdttpKqbTME9tBi050j7WF7KFChzURXYZj9uPGXEVksWWqrUHhhijDK7rlc_t3UR45C8FR1haejUi26q-c-k-Y6Y2PGGHruOQZHvYto6zdIrSR3x_yLUGPasPvz6NeJ-3AvrB3snDHJtuS4FsP76K7IoOdBvEM5FEXb0OPfMNvRaiO0RTAERBpQph2xiHurdXhEmoy85pNQnM_oF8bjPPuG9mVegyqxRij8xNd4N16aGsuMIqGzSM1eK7s_fj35uZylnNtrZEo-uLd-AWaochObncT-bw5b8sLqpMTvmSaNPG7ejlkBGNz7Z-aMDho_zLlJ1FvntNDRfijm4ID-Ct6d7xmx54pwOLbeLz9Nt5YiMDntcbjcnfEKZ7dIQl8F-6s9D_Qbh1FtrduNJNR_E5ypkRS3iECv0ldv4l_r3DPhiIPTqAM16W2qITRS9cLGpY-R6L7Dw8WvXignSTskvNAzmL0-e5j83DZ_yM1sipnrMFxWdFTi_NrACRW8B7XdPsOoB9Rk-MUdp8dIWT05Acl3Gmb385801DGVIvi4JZEDr6sRCFwFPapV6hhEpDUwzoq_yjVAjstwyjNZqD0XI04YCELD-d32ucm0GL2mQNTgU86DOcW66PfUWQMAywBGwzsI5Cx8NjlDLnncT9TaUTpNXkwhcHMfH1Z93U2QRqlkuzA_X3tImh5KBfSwPb7XVzNpLz19AU9vciOn1RwEC9uxLA2yotzFwfwPp5_WapsX0RH22eeEGA5GL9yqSg3Z1mRQOaJpOZ-ZUpy2-50vyVWLdANn9ICJVbhCk9a5yDmzK4J-AW6IjEN4De88cU8lqtjG4cL7-kauVlOVTNiN3MZRwfrFMa_PtRlxmHnlF0Y0vCIGeT07Re49bKYQXETmWg-JMuY8Kr-bmXhoZZ-_F0XKA6Vpj2UuwSBDJhhhPt3kZuVnG7-S_RYpciPwHAtt86PtEwApG2ktIHO0j7vfjYxnxwrNggi9no6JdNL_y3ukRVYTosTUDy8yUGBupwQnkfhAcn6C1-DyDRUaea26zQ5baHLR-yA5XmlqeHp9oegKERckRFVldHV8g4TiAAAAAAAAAAAAAAAAAAAAAAAECw8WHSMtOg'
_SELF_TEST_SSH_PK = 'v3sxF9EbIwXUmnof43HIDetVNMJJnjgPmDJxC4dSvNEzTwxwWgk6waPxyleZSolOUyQ7ZU7_GAnPI_xGNn7roadV2MuQg-VyaEwkqM6WDSw-vZaeGRHLc876cgj4CNly5MaFG78CjyXQoiNhnWL-ygXkFRCkqLEXrlLF8sLOHldHrJdm7d7hLK0Q4sgtDLhdeJf63AubJzYLiDSWuKehU-WTazZDT4EJHsXvasrpY86Gt873s-H5z65uulwmv1OxzWR8visFLfOzmpibHNOChdZ-Jui9cu-WITvrXl5-8g0VnFzSINpo6egoAi9l70yTazzfRfpI2LYcMRWZehm5LfhO8E34jrxfTs8qXpe4qrbcdOOaMpRrX_pOFwmnfmGJMQTzE0slJM0CRAdIOadVS5R2IuwFHg-wvq2rpKgHO3HTdz6khFQaLhqBhofVdoUqxa3RYtlcSg-lcpiRzGfiP_N0kqOdkTgRN-3H44l8GqpPluZ_GVjU7ygfKQIuqA1VkW4tCBkdwDciFgHX7MQf0QvlNNWv3jP7oa4i92fXK0NNU1MJxs0xwGRQ10lQ8NVjaO3j0y5lIAt_N7beybGcZLV_M-Um67bjZ6oszCLCj_Rt9Nx5-WUA8_bDdUqjrRuxr_a2JgIreNqc6MIx2jdhu5YaY2BSJmXzgOTC814DOTcg0PEOKF2csGvn6l3zEutMDinF72MjV1hus_DYQYemrEZfDb2v3FvV_OlJIhWxlD3f8-9LsiRz8dRN0UL3ztWvErMj1zJR7PL-8cwe6PsezFes4oPNUpG52MxW1iytda7bQdMczhhnV9gZc7QmiKFGFKla7lT6t5Jd2Ek9fVFaTzQtxruhEYhy7RL5Sl7ksB_DbyfXcHaOlYFwZ6flksRE4cAvZDQmsv3wgDIIQ3wZnew_IL4DeC3EGUmbz8qxxPCCVCtT4bOmQ8JDoO5jRMOJnrMXXIPcbKEbrT6HZ4wkZBQW9ZNgCvHf1cgo5DX2IQmzaIZS43Ay9ZVwtbTCGuaeRwQbzGkQ9GeM96eYSaKq4f-TzqL974an_gPpHkC0pvGrqilfzzoIgZSA58NZet0Q8Rx1Nemsmppthrq-5cZSSP84RJVn_B6lyUoE5CIvvYWpD2zxuriqFdXh-DWdORAFLGn3S2t1HLoBAdx2lQQ2UCN8eLlUJ72VUXorDRpRCZxep0kXbyXbm5XxXnjv5cHwzYDh46xRGl6cuTQy51Ww0_Qx0wC9tJ3NxbQmw7kYFgJziCYwO5hTtP71HkxVnbXTvx2rQroLvcWUH4e5tZueK9WMV64X3-9kcUu5qfRnt_8zuIHuL-N-SsDYt9fK5E6HvTMNO4tx4xD6WAZQ4PVavZXapC2JSQqfBtHvT70tDDgBnGPzdSiLYhWsdCxIywQYd70Dx17gtDU_S4_JM26EzNJGhT39pL_e1HMfk9WSqk0l3lAyPEAJu45FoMI5FOBdl0VB8AFNGgW7tL0nwO-63fPzOge-_ixgElLerkceyFaS85Nid0YqXvf6wXNqBaiNBXPB4UBJhoQZ1kNpSnlRHLeFyKx_joxkWVDEgcxJv79-uHV5aILRY2woq1GGrLlpJHOTEjL3dtRhENhq-WKXOu_MDIbSSE5JFasp3U7c3tiiMiRFLqrnPfhuDF0Q-GudS3_Nhu1JeQWPDGym0Lv23oHtGZQjw1_tf5SCiTucxZW1iAlwif6kZ_rYPH3WnLm9YYkYGzl1ldIdNNqxbMXuiyXD2dmcG9k3sE_fZVZYChP_FGJpuryCF2fJOMSr4gvD'
_SELF_TEST_SSH_SIG = '8ad29q7vcaSyRROUbOqiZc0mnboEfgFp9G9ObPyrvGHDfs_5o8Z5OqTv7mD_KDfQtMRuviuv5DOc4fPM8Up6r7H5F88cKXxaKgJbYfHibl5vmyom2WorLDor9P2AHAhbMg_qtpWaIAPTV4m-YigrF72anhTQmUxiisAPMwIV6dxLGSu7NBhCL8ZlEYOCFmDliyIqrLvbo5Mhc-t9OaXSRwoHrE25QQczhEgWZsQmjlnRt03B-hTShPqXFfjVQ4Mb4k4JM4MBKkZVL8LlxgSYr0AmXMx9jqZEJhb7gbs5LFjTtYwN1SOFt1xbiKZoYvLk5fDAX8t3t4Xpxx6wVNVKydo4gtVFJ3072QYnwwm_MzZZawTE9OORwDAw9aKOoZ9BjxW7SR8z4SfFSwSXviD2nJXdZzAsJ09TzBjpyDISg0cJP1dmkCmcSfdkbjOrTGoZPVyzpbIiyRL52U5qSf1yxjta4BQF28MFqsY_CswrlA0tSdEh59KqGOCiRBBC8urUdBZFyVp92t38DRTf3RVuMtS2dQd8usE7EPQF2nHhLkEJ0sdbikjKlALyWzTSDHy6ZR1epUnrJSQPTYmZSuP3_Mj9LxQRRkh06tVwzGvfuP9f3iPSH_Bt9vx2atKdhBDWiLn_QipkSjpxJolnt2HUED0ojE15jyuLV-Jchoxo8aDY8wfWjsIDs2XckoGfh_rIj01FEqQ29nkbGvqNtVYOaa9EtPnDo9OuEloEBjK7E0WmyAxYNH83dFGB8tyWtjCvsCYrdlG7odBtV3yIYjM_LE8v6yp0ZXAJwc1UwRct4YCqnlAZcAM0JLFXeGJ7AUr_vJvtgja-MIhLQtmosCFR01XLkur6nnS7_Y6aoNTvWCGAyJGwh2VMo7xpHPvd8Xxz-rBE-iXFxkVc9pl_fyY8ijsUgW0w79KLqVporXPBIMyc3AH-Ge0m0_3-iJWRmsLcUW42v1AfUeCU5Od1JOOZSL9qccGp0TBPU12Inh-FB6t5KJ_Jb6hDU6SNEbRt_y1xxElPIy7juxZBfXAfl1HusZRuBlsaEZhiVbqCgppv_GOECU7HD_-u7ZdvEO7gcxOSvLbcZU0OONEyXrqjsfp1Q8Kn0RkN5iLFWHDe933GGP1tL8wBUVguu1Dd_ghKYWfm-BfWjyrjZNmCdj5gMkccf3b3QDF3hfXW0fr5FmEvjA-SeVxen_fcnTr0bQHjQ6odmhtHwSEYRxLLp9rsvZaiwmlhvKmG43qFmRWP4oblyKT_7TkJ9AcajN04pn2L6d5GpILI9W5KxtH09W3lYy7fWce_oZXlaaAIYOzh1t9A47PTcPb_4QjcTTtMK--BWTmSXhN8Se6DSOY_RVXGY0LOsrB-OtrxE6gsxaT5R6J8jyYVd5P01bGZvl9xmJADt52Kpq2LSbAmcKL8pNMNY4nRcIAKpDBi0eE16_vqtG8gQ2aTYJwYl4fPM6g6dafGTslR6wsnTw4QH5cfeuMdJ9CWHYMwNPUPsZ4388NRM2wtNYLy2Vr1bgOZERLfIKrx5HjZTRq1I1WNzqEwnPMH0l6qrY5JX_q98zhNCPRBGvzTGkQCpLo441ZuterbdkwA-GU3iWjW34GmalkiL2A1sKOAhYcnr5okZc0ypS0d_dP35hreAur3y9w38AsajI4OkxvVJ7q6LCPYKuowWOnI8E7hPSrvHVKkqc2kQ09-7CmhHamQgA2qhO55cyGDYh6zk7PlRnXgLPOs6EzQwyuaNHbtgE2vmDDo26QsqSgRm09pj9gb-F_41aAdW-NWGJXcuxAfbAq3acHgynmRok_bbsZ0OdqCnAcWRR3WACI9KoIZgJJYLvmZBQV3htfrTuz7gQ8inXmRAssE6ARw29h39OVnpmnyTtxprQMgk7BN9yMmNh4RyVrKY0oh3uE_7MQu0UHe168K5jgRRushuiwubNoyH52ND6YYrmqs8expVoO8A2Bx9XNEDMmptDRbrzOROE78abxv1T3nvJOPo8JgcO4b4tbAPtgkiT1k0g_x0r5OE1_6nZzhT2w9Q4q1q-lggrGn9VaB8kAg8gpCeV2tBORiwftkQjArxflecTSEQ9T_ovvTZ6rJ-zHy42cloa8GzZNJhR3sRP9cPvTJ2LEronbC9D-tq1R5SRo2YXEqFEzrm2_RxJkOoXFv9VBFxdCRFuGAI-y6n6wFWWJO53zYQnTsFKTbZ_goWgVxYao_N6CRSmetlo4UXd-U59uWX9P-92Xd_KHnrWj-MUwxptz03VixTkKGU2LXa8YkUQEyzDFcph-bK9L74W3JUYr4yC8nIyYMJi3dyfU5ti_UMFOR1NW20J3l62YB_uZHvHAMddUFIOkahphq_K2xo4nmkQ2pxZQ2TGk2QdGEZU1YyEO7Hlwj7CS-eXq8xB-OnO0lMyvs-gxrOxeyXyQsLf28X30yBfjrjPKHAswKQ04YOJCP2bwgpWrlhFHmw0zwxHLHzHS5M8RSlrPyM_-sDcU61z8xipE2L_O5Ed8VnvbCtx2iGnNOyqZe2nItwYhBNO8YhJfOIH7avJwJcn3neS7liMFF8YJSQ1jJpXpKZNT5yUjufZQ66GCir9O9SEI_aFiachILYxrbbg5YBOP6uVsiaLW8RQPeCdbmhaDnP1p0D0cxUupdi0nk8-lGjkYIeFp08VMwZHPajO5i1BM3hLbaM-gXAsmF51O9YypXnDWVrp39TFl5UcQFnEfCuwkgl0FtuMPtKsd4ayBealKbQOjdsOL_UKtl0Tl8WBSFGxMMefduJTYGOPCNg9tzzRriSKQYGDyy6cOrP44cEkefrHTkVsWYXpXEz2grCLWpFSfgss7zrG2iOyP6B-4ZljdDvBeVwWXFqCwzmPODYzZq4Pe59Q1wrcIBnPnL32eCcyTWWaTybqNFbAJjFFXRJe158EycLpdpTKbWI9Kg4n3xuafkoDWPJ6lgQC1UspHy2brjY96kSvy0NThiVHDQV_YKWNpaffdcIXaGsP08T4RLLkQDLWEDNfSsv4tcvXWdSk7AFb65mO0EtpLDmcjoDxksYLJGUMQIa5WU39CZkBwea37pVMHRhoOcoR1LzlFpKJQcGFKRgel_TFI_0TjrIEhTkeI79h617-MiPENMUnul3OXo7woVFhopKjdldHqJnKOtr9DSGCYuOnuNp7W51eXn_CAyNTpMWWt-f5KxtLbW6gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAscKTgVxoyFiNqQSpvMXO7hJVFBEhXQ3fSJgQ0WVL2hz4WwA2zmCkDTXkmklH0tHUo0WkARHHdZHt53IAq6oHpxizsE'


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


def validate_rc1_release_config(
    cfg: dict[str, Any],
    rules: dict[str, dict[str, str]] | None = None,
) -> list[str]:
    """Enforce DEC-01/DEC-12 release readiness in non-self-test RC1 gate mode.

    Always loads live normative rules when `rules` is None so RC1 can never pass
    while any Core normative rule remains `open`.
    """
    effective_rules = speclint.load_normative_rules(ROOT) if rules is None else rules
    errs = speclint.validate_release_config(cfg, rules=effective_rules)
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
        ("draft_with_rc_status", {**valid_rc1_cfg, "version": "2.0.0-draft.7", "status": "rc"}, {}),
        ("rc_status_with_final_version", {**valid_rc1_cfg, "version": "2.0.0", "status": "rc"}, {}),
        ("final_status_with_rc_version", {**valid_rc1_cfg, "version": "2.0.0-rc.1", "status": "final"}, {}),
        ("rc_zero_version", {**valid_rc1_cfg, "version": "2.0.0-rc.0", "status": "rc"}, {}),
        ("all_zero_40hex_commit", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "commit": "0" * 40}}, {}),
        ("pending_seallink_pin_in_rc1", {**valid_rc1_cfg, "seallink_pin": {"version": "1.0.0-draft.26", "status": "pending-upstream-draft26", "commit": None}}, {}),
        ("old_seallink_draft25_in_rc1", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.25"}}, {}),
        ("old_seallink_draft24_in_rc1", {**valid_rc1_cfg, "seallink_pin": {**valid_rc1_cfg["seallink_pin"], "version": "1.0.0-draft.24"}}, {}),
        ("placeholder_domain_in_rc1", {**valid_rc1_cfg, "domain_status": "placeholder-pending-oq-001"}, {}),
        ("example_tld_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.example/spec/v2"}, {}),
        ("http_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "http://curator.relux.dev/spec/v2"}, {}),
        ("example_com_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://example.com/spec/v2"}, {}),
        ("sub_example_org_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://spec.example.org/spec/v2"}, {}),
        ("test_tld_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://curator.test/spec/v2"}, {}),
        ("localhost_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://localhost/spec/v2"}, {}),
        ("ip_literal_url_in_rc1", {**valid_rc1_cfg, "spec_base_url": "https://127.0.0.1/spec/v2"}, {}),
        ("open_core_rule_in_rc1", valid_rc1_cfg, {"CR-WIRE-001": {"doc": "spec/SPEC-01-wire-and-crypto.md", "state": "open"}}),
    ]
    for label, bcfg, brules in dec01_bad_cfgs:
        r_errs = validate_rc1_release_config(bcfg, rules=brules)
        if not r_errs:
            print(f"RC1 self-test FAILED: DEC-01/DEC-12 fail-open on {label}", file=sys.stderr)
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

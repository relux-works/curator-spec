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

# Real cryptographic KATs signed with OpenSSL 4.0.3 (ML-DSA-87, ctx="curator-v2:ml-dsa-87")
# and OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") for --self-test.
_SELF_TEST_M87_PK = 'KC8d0VQqiI7ouH2zbKWsUG4EJfsfRwNuHUacoUN6cSUd-QW8jw5Kp-ktl0sIF1EoBwmIokojKC9eh1fFYCvieDIIsWney9lRNdrxEMB1MhB-vD3sLR_6Ysk1xcsS1cum6TTreW-pMCUjC5mytpifg4Z2xyu4FvKzVI4f23xIsTbz4nz1CmOESJrVpNMGB7t0xBZmRwEAKHblvAH1SEAG-tC1YeLIOdLSNRW1Ia7G1WTJWGZsCgcvYEtWDkRXMfhqxHyn170wyF1Y36Po8bcmou-qGPa59nm1nmj4ZCN7SQtVRX2u0psDGsrhdDTjRm1rw1ZRl_Mzc0NHftiUxC2Iq7vWi2xYyo0v0C-rkuXSIQSbiWG4vGTHoQtc_EjKQWuDUIdE307DNkFMUoKxEFNWQM_WmYYk_rUDHfmIYn1oXgdJXEdYWFYg25ELjou8gJuGLdWRwZO0Tb-3uPdT3Sg3cIDjf5ri9Ia--akQ17CsXSpd3PD6jp1PJN0aXpcOUmzjWJeRZ9rzBEJRqEOV4gZ9cQ9Iw3s2jGUsHC2I2Pr34guni2KAUosPLvKBNlrCE41-GCBWWdZ9etaW9sDdQq8RKNnnP-bAoFTCODG8m1FbSBJopTkRtUOy0fORzi_OqYP-6CUUtnwYt1ubv5S3Ej2BlxjRuhrawQpmwOJDwIBFFE7spIKYPsZrGFte6xGkKb-qqI7Tq2qYKPM2M_DVOE1Hi1aS4LHsMtFH20XzYEYwtczSIYMfpPher77dztKfMv_2VOYsGdwj6Hj7AppGC8f5LRqmL-FDmhmnntDwC-Bh59jZxkM68y85p3aosT4hjoC_CeKAZotq_g8OhHbvcfDh3qnGKEhTgt511-OmeSzWjPjJikDVUnAM-Oun-fa83COWiODXkKejybrMUVcDN_4I7gL9Yjs8XlldWpAn9cQN24kuX4BsrpUU6kq6UQC57KU25J9xTXCCI3y6B40AWn-htfdL9bgYBBv2ad2UdWxjCwkT9r130uKAe-3FtZ6Cj4jw0brXu140Z7h0h55ozVdkLocKuzGdhD74sHluGxhJYrhbHZ29_eGQbO5D4iSgg-ftQGqNzCN5k5W6eAgkunWs2vH8JmGv79u6wOAB_hXasyWpXaQ35o_e96BvfLSMixK6Y5WrOW5lVieMPpgZ15lSq1mEi3EKY6tm7ssHoL3c9nYZyvr7_lmaa8jK46Sq3c-qpGGxB5Ade0BQTZ-41V0F7VGAbb7oEDPVZj9kNrQd1LkMWa0ODejP6aJEJXuC78qvvRI8x6rEX3xQIwVYwNfUii__bFHiVucfY1Nq6S3S1ZfualPtkN6h-lm774rd1xLv9fYadMds0vBRUooqe_S0uB0JL1fw2J2CnMuWmgnWk-t33T6Y65UMgGfBQMoFnIA3amK7WueCmCJ6Zsyvo_8cNLxk0j4y9LPDH9gBFAV9LJvphb1B6eiZtHiWPrJow3b4ypWr52u2Z4Irjg-LKLuXoEcksnkIrA_53pt3mMrtpoH2LxPTvOq-Dc--2tH1X6lq2xtT6guucvVvHX7pjSosnAUJIfngi0fW3RHPC4V8a1SARUdawY7gMjGHw9Ar-9JVnAQbOde9PAdRDe8wcX2X9jDSx9tvkEfAfTc8x8TnJir_vLJM7UWwmownqpycyDwXcPjLs60-T5pxaNuG_TwYkmIpCXFLEuSN9nOfpe0ywol_WCtTRSE1W7-UUwKtDjQA3FRGlYZSRflAb80h-KcCtavqDojoZYmXHqr27Qu6pr2RLh5Inf0e--mRWusfHjqUvxDoeM0RGZvksXKFMDGP440fOsO-M53-O6s4KKP_CEbJPQK_c2P-Qy85_DfomdkiyxeFp2DK0XrinYzpTin4JJRBPKRpBogu4WWkyTDmK0NLlTLLvcgieSgi4Nm_nNvn0h5N9ZQ-TTDfBW1x794H-cERcy5XGpHVf--32VMedWZPkrOLF1XC53_KlTBkqyaAy9X0eq5kgejXeJks6Jv6Ldzo0WCXtaWVXhGAEUhE8Yd4pTTbfhxvplQuBIvTlcqYrt8256HlcjZlAQigAoMKo-zKt2LbWZxK8jRFgBQkONYpa7sOiO33VQmsIwQNvuWLW4sR7ALFByBWLlZGebPArSOACr4ud4krYE41JdvOyG2VOFWvZcHw60RiYRJ5Q-Cj1rwltDoj7sSxUWsztBAS26liskwGUZ2Zi7Prcpb_fRMbShWEUSYC8ont7_brdMLST93dtYzxItHejLRVJgqlIhRsXyncXrVWMSgKhS1GawZyYUbnq5SYi026nY9wVLkhRci4QJsXbJbfw4uqtguHHgoBiWOxwIR9Dj9opLqE5klaSTmY8cIY9C19cHXFZ3wpniWwvkkv_c7QCBpnGJhFuxkhWeRpgyTWvA5o5z-UAmrgNChQyyggLDshoot-DIPY60eog8MmzzH4doky43c7dOV96d4xVpVk92e4JBKzvsgNuYPBpT0BEgy1n-I7qQUa5z5K6qz3LC1URzV22BxUnHxHrCriavAuHrkQmHp-87NOrck8lGom8FXW1QpjaKspqyGQoHJl7h9Ze7kiw47IOzfRDqt2QkzKFbZo0SR_inVB6aXv7V-9Z6qxsUgdb-6Tqf5AIBMMzrvOg7xt54AHX8F98Pf6_xWlMnqvLfhCa-PzBpmWVJcXhuIbS55ubmHktggnPo_3c5cuEd8KZfV9GuEBh5j5L9O2COqmxNXyv8YwEszfXbYfSmAkp2Seh2nVl5OKAv_HMgypWFKNnZAsPAg4FGLLNNpsNuq7zXNBoZ-CrYrR0sl24aWnkd5H-LbVhd5nH6zmbSO3oT23prentuMhUIit5PgZvXItPIfhvirogJ86Pi3EPEjY5at1r20OemuznvKi_rI7RjNowH2fJgveO1Smc5nZOmHei5Nx84soX9Yfa8OWyltErZTmyTRr_xgZcjh_f71F6RDpnBYn-zuXilwaYJMliDf8IHy6LqT8LEy77g0lixP6CfvGBOfk0qOfygsj1urQDvNcutOFvaWDLVLqW2ceo-6vf_yuAIGQzG_FqIWNb75rlb43nnVY_IyYt7gMDFHuuukfkIwZrd5c0QROlajyJFN6RHOYQLNeVH1CG6R54iKk5kKFzVjxCSaKp3RJ9S0sg9dFZWHfX-6auO2UbIaCW-mJqXUMtMW2MEhSEDXnXxOl4SRvvHUpZj5zC0AgLr1RQgUpiuxlYtAB2Gs9bupqZ0fYOJNTSLIDAF4h2xuAcUSUhmkxMBszxKjicLVI8IzF5c-ltu5KQsNdRapVOXc44ms6B98iTkxSGz4vX_6F8GhzUDU8ViOJHyWLMPPAk35rtRTSNXSu01yOaNXf07mZ-YciiSSCgQNv1_suW-OoGoXnJMcqvx16L92UUsw3xdmcNoR8Cb0lH6MsttjbLYoNs64dwmfx5m2IU9lH2b9RnehrrqvPaz7s'
_SELF_TEST_M87_SIG = 'rca9jO-LkLRWw9RjDzjvwY-ATHMsML0EKg4W4Bim9tXketi1XzjNv6S91qo-Er8LDAq6ZbYBRWDP9ZWDMwtODWY-Re8a0ELtyUW6M0lGGHaBZLC2gYjDyZ8NbJNTvahfC4mVes-j_avZw-IlortSHUbdyYn9WCoMIigIFle3c7FvgNjMNbiB49x3zLf_tYCQEbKAMlZgeQOSN2_Jy8v6X_vZwOSLzf94ebX0AK2M1MXfhLHZkFcIFbDkrvv84YTxmo2PuGKKpmsvujzORJ0kGPk0z-tHZoPIskAFJHcuQ2qZzWijkj9ht6vvU3KO0cbnsScsrYCLcCb7KB_8AUqCGGpHikfsUim0u0hx5XuIkkIXqnpCx9IHsz7zIvSeeaJYqW4B1dDWFod96CWNKYqDGyjK-9S-g1LWg8AIBwD5FjtIqvy4pXCUPMdgarH4bZjBgeQiDbrU0bLTNgTzaNVJAhSXaPy6Vm8vLUc2zRAqSv4vAy-QKnadiPUWqal8H2Kpy9yTdTDQ77DN4nn3VSBJcydA04fuG0kCUSkeZ3IFkjR1niZN_awcHcf1l5L-1-rZRBKugmt7UbPP3m-5_wLyXYjCpe0iWFO17OGAnJEVhWqmTFKQFZ1_qBeV6DNEuzbD0GVrxbgX7sT4WQsIkyTPUoZkr_Pbo7WMZTxdAgxOKIUs9ICwkHFEzL7tuo1VAUpG5Dy1Emz1hWnNNyC6UniId5E6s06f5Y9Qsdx2NzVHQfsJMzX5xt6ZaNoR3ZJ0U9OHFbTD-aYbURgSzyVI3hstOHEOpWHRtQRitxSBmodvVmpc0omF3hKRCuq031qPuEflSO0m06kOFQ5JwilYR_58vfWo8G3Q8J9NhykUNrb_3RiJC44YZdyDND8Zsxqcj4Ggio5zpNrBUQTnEqvQQp9lq5p4saVAHzBcYp3H7my_-yd2xE6xdr_lxOHF2O0ZfxJWjsFQdCiaO0659XPyan7kMMN75pXe5MQBqBu9Bb_jrLUEreoq9BWsmKsGS-PLxBqVcnJedueF2RBYjz-EIosmWxHIS86eyjCfyvz2ulpUgGD1pRVmn91AWLuHNGF23IaLe_CiSxpP1brEkL-hdGS3dDhJ9bwnmGf5POajXVyo1bZGMO193FJWzpZnYOxRlxCASvgk3v8DmL3BZj_C7Yn4GHxX6xghxl4Cu_-xURzpU6CGV4PEZhyAhl95UOZoAvLv1w6vWr8dZxJORftKRYwQNPmYVqUBXI7eMeUuwf6p2Vjyf7PI9Xen_-6bHK2_wa8HtFqrpqBhpkvkOhYcy884rHhOpusbHXPd-4XtQ46bBdJPo2aJp5vUACgxp4-C470DNyVYOV9dpGw7iGR_NyhcqWkeiZeZKsoeYlHDYuvkdjA-DXpiLCxyX5H90fmBRv8ieKMXFUg3CPcZcJgjTuIqDk1WcveVEUzzvMUw6RF_l_pBjyw6GIuHiFPvBeGK7hMreMD-BL0KpN_NEd60N0gVICmy09K_NKXuNAHcgNmVEhvHHN8sGmpYaT9bayWBL0MPha4onT_2gv3ON3j-3hRgE4NUpS3JCmX4UDSqlFfDCPEIbLOPXxWUM0MjKv9UuXXfEowMD6qHNVqI77xBbO0C4NZo-RTuBHEPbejZjzLpbRFSWpYoeVp-ztkOo-puFYJFHTtIZpw7sv5IFLqxFJVlbvFzlKBHSlLQ5SjK1yvVlaLOAYQLzLB4KvQBWap25L3uMDfop3AP2mb3PVNcSFpO5HNs30M5L7QOPUWFsWXWnF7Kq41SrpmHYT4oJQEW9Mdz6L-cNn7Hk0JchmsxjJozPYeE6xRi_tZ5UKVqQeSj04cNCAudMkLCCpW5QbqkOMMmEmwgxeE1OH62UpgpqrK6znypzeDCtZc8LM71r7pPBFTvco_YE7tc0thrWb-C5sDYQcRZYTTjTIX6iRtgZGZgbPJInWAExaeisieKoPLF_SPrb0NR3y3jsiB8pOztS_Nr00sivVszxkNoW-Y_uGuNW7o7NyjGwLHfOdj3CaDA8dH1eNgrYV5XtlxPdbMGQG9I2TVmsGEw45tx-rp9oKzZW_NEhW1G2OFAiE0rWPrsiqU6kLMRN_hnD861FCFUGqgptCqJPu8w--j-Ztu39bzgXM0NhpGilDOOE_0p_AbbaO3elMwS96rPMUvrtiexHakIV9Di4zBzqTnwNtFih19Y1NLexVGhN-2BgizxUmQ3t5oNHxaic-tIoScKPwgu2StbVmyIgJioyNK4cLzSNnBWRQbKvh_fHsJV7oIkq900HSroA2ss-C8kWcEDyQQ0q_SS2-ci3C4l-l3L_YXT_SK7RYVeWS58d2yIOMD8HTfh-9xFv4py8FW1D0E07HN4gdcJ1pEzfIsTCs9lYMxtg4Uy4-P1gYm_tMzTBd0NsJpiU6PnKsdTneCHtamdY2pOn0VMP2dqy4rLHGfE-XprJF0uZZsYT81b3ly3EhMuhlCYINPy3DDq5IAhWKlbVFnI2Ix-byGAI55cLDAFZ_odQ1gMK24nmr7j0Ga3EmAH5UilOs2wRL7Cmr1IwJAoF1z5Ck2X5wYJgeUtjFZU-NPQNsMJL3gkDe-sEAbYa9pwZa-q1U2bKl9wNWpZJjkzfGweCyt8ku-e_vXqC_H-RwNkQuBUZdW7CyOzT5fUigrbMOwr36ytwSfhOUJjRLRcIEnpWVDoiadRHl1LcdKFw_rTQPrpUCioTb6qgMnpkI9KT9wZMDIJg4P6Cak6w0hSjdlDkE6Q0BlJ9NDW205QMJ9nOrLIOdiqd-3PMdviODojNTB9iAA7SewN3KOfGfejFswWgu6sEhjAAeqpAOpyteKVlDeFFUDqiik2_UKjHNE8JvXeKNxvvhzs66sYcsXwGd_4K7zf87zHRiVgkyHLXm4wkheRp-XH7YhOFOOSFujTMx53yYioiK9ZH1KIoFmME3nZbhtwDMBKBmZLbLQqYq5k1lbMDpCDg_zJIVBKk3jOPQjb7t85iQHz1QvdnGESRuE0rekY7ywVfeME6p67pjHS1Ab52A9UoyFBPejmCYCmlOGZDdJLyBWDIMDf8SdcIZ7gASOJo5kYwtvgBehKzWZw8M_copSlvaPO8gpiy4kpAfXtchFHiZqq120Cr8BpEgqeuXGBWJ-SoT4lxhjIQNpDF5EyujXVOa6nwoBXq27X_bgp5vRb0cd1Yl27UbqzcazfqyQ9iDaqJaZJmg5UYQGN6lrLWB6FreuK8Ig6rAF80Wco6U2o4na_5B3UofA9ce31cy5fTIT5n2DjyedX_wREkuxh6PGIedPW0Pf6mNWe39T7FMwdZJZ8Q_HJeQvlu7jpAqhrW9zy5epbDVKRV9-fJJWF4g6VHDZUSrDz_wGDx61AaZku3sayjpbtqbv82Y3DWumUa_eJBhorXFO18UngK8lbgKO010qtbx4lYglKCk1wAnTbAYiOhzEBs14HFc2uG7ClOrQDyzDKv_ZONGxXOefmv0HZe96MihdvvcQ3p3TXhn4jE66x_oaUCvLhYdMzgdpufLdgD84c2u0DKZihYn9BqHNxWTck9qO7dLCH0IuI-lULu6r9eGAtfG2uVr-GdZ2PQB6cS9K9AcyZUtSwcyTPjQXr56o_O2GauPMup-_7BADwOdftFaIblFMRaz6Uruq8iPBlx0RFjf_EOm39qwNtFDtQTJPept0fCTcLVB7xoQjB-h64fTRW8lpHGqp4ONsl6KAV-YcoEbCyxKAGUmz_i33kzXceGZ4AuhLcR42hU9Jx-n_JnDWBzFFVFHPFTDRzu6NzM2_zk3EVQzoKvRaR5OfsR73N2LxtTs_nfE0KBVCNtG9TKSNawCejxPrl-eg4vN0VfLxchPieLZhcFhvtQb_AEESAlWloB6s-9leGV0nU0vlnZqxIGZBxHebBgtsQ5lkXhPEB6H2YTytu1OGRiOJDkrfWZ8Y9lsJJfkpeGzSpJGSsusN5P8SwzQZyFmJtTJQmLAbKC5vas_q46M9pGFsmlZJPgOgQ6lE_TjauTGcvYP-H9xp4jfaezfVvrw6c_a69rJstO88GLLZx3bQoKkWVcRFH0OKuX4RA2TPGHnvBRHcMsbRJnpJhUMrfsWzAxMpDmxx--_dOvP9YoGpypsW3reWLTmnggDSRxBnCa8UV8uDPcdA1weyy4kBB9stMpW-zvitKRHucaEAfJtaP7FyudqoFXY_4KCh_AmOtst317rhIFIceykh7HRQxyBfIIjZbgaAyR3_DYTdOivM2wGpZYB4T1FYWst_oPBuiQ4FgOoizXuH2P5-9MfwZurbQyhAiEPDOprNyOLjkTet2JjH9VWlDl0c5yd8gGm50izxMtOoy4O5JNOHIwRR84UxfYOOMxkF5CKOMo2bko98p5j7z6l3UUVcxSbsexbag-w1Yb9ZmqNTUYYYlM-lPz_DjpV3Yb0YaavYUfZfV1V8VpVw7GMq5YnbhZJKA-BNYeTytxs5FPA1RwshT7JwOUImJKqKbt3EhO1oRRO_7c80hf1nr5ljIFIMawUfYiD9DY0sqwWI9RsSYdQaE3yhABGFd0gtyDmc5picZN38R9gzZyi0DU8RM0b2uR3YEjf-62tUbfnc8lyTAbE67oi4rm9gu_dMpIPnkFzuG2wjT5JHQu6rSTkjojXvoMFUL3W-29pS4F_awpXuvEMl7jXMqjA9Qqlk_w8mvdYAecHVbOf0PXC5V_qxfXS8_jf4ktVZsjIdO2IbNBLNnUAaVAAar0yEd7e3UGGVWIbLHeCCYGK5t3TiimIP9jMK90gsdwOwJ5sZYGrARYRHXczkKsQ-SukF69PmNjufp6kMppMk9NtO2ZYkMpJtSogrXxJIeqUJaawPQ8NlVw6meiJhLJ0uMTpWMMeaCVE2UC1_5rjnxanUkAujHW9KnrPLeJPL8cFcaTU2Nz13T8mL-F40T47CdO-xxJF8SZWMWiRxOtHcTN56WaftJ3Bj9Z0vN2r_dbPz9cWDUhzzLFWlaaj4vmD1ZWGcvqiqsek3qq8Hsuq8xFa8Lar_vGaa8iCgt2a4uOEnuya5NK2NlEfqZAfkggjsYZgebFidW2mXXEXOgHik4UobIaSsuYz9_tLzYK4yc-rQMxRVKIvg8MLXfg5oucPXCl-RsABZM40Ssnh8WdIrb59gud-5ZrgLk3_1MuqN2yQC2jxqBm6A9CG_qxJbQIJ80tvj8MvYm4c43m49IGwxHValAj44qu6MVVzW0saXWUizGq91wsGhq-j27M8CEHt2k8bJFulBq7LdCHOAgUdJ8T-d1DMgaPOGZx68IFNaTl7jjGqXiJZ9VNDQ62Gn5kWA6XR37sEyeQGXF8WaTNcNOegcJDE7fRSG2wytZ4JOVBaPpNqoj3wzsvZwnu6orMUWxSEJhdzxW8XQ2THTyGjNGzq0jLBMLibVZAKrLuxk6wY2smc10jvCJZiTLJUhJIZlw8MKqjcGwzy5t_q2G_gzh2zzxK66sZNm3hhViQYpiUjlYpW1YCw4CLAlJNxm32lEgdHinD3GYRGTW1J4uCQ3Y-LwFfZTOqPQEjW2tD1npRLpVw9eArnFvg2M_bkN1bNiY8F5w2wXcMYDUeXncwTjc04XNx5OCc3lFcn8KyON4wEINs_yUFtDgjF-ZBmVvGpdzVifKB9Rslcuh9r8yCFqb2ODWIOmih-pmAQbeqOFPtC_OoSU2hcAgk6KIBX_8eR9bVGGFpZnP0sZ31V77Kxp0MRUg-xYzsDYhS04rSk9NHTE9iH6rTc4DN6WgXhZVq9Bau8rLFk0KmGrNRCchRDPRgjRLlPKJnFDjNkMrF2EuJxxr4tXMvRpQ_dsQWN3vTTecW2tBpTjjff8BXOqUEzC5j7I-XFKhG8Qa_isHUlxfMx7JZvNX3S0pHBnCp-XLs2dRon-O2LD-_ZEYp-EOFTMjSYb-iK3-xMvP0VhSJWYT42HHiM77zizESuF-Pd1SwevqBPlb3I4mhLekMuofihhKDkN17iskV7hkf1zx3r2sLsf_Q5oH74HklPLcgu9n9fSN9_d4YVIONxK3bTJNAJRdeiy_WKAVITr5MQaVTVzIDuFSAIcXR0xjnvpNV1hugZGU2yQ-UWKZmpuzvuoeO2vV2_MXISdjaxEYLVjn-R5SXWSdxfUJHSLUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGDhgeIykwNA'
_SELF_TEST_SSH_PK = 'eZZhZ6tRZmmQE9pbMn3N01xUH9ghV2YYuCxxg7GTUHD1JXrcUkXLheAaAPLKcWYGZU44GdyHMqAPG14kVOsjDKgUZia_VXls1vsiNiPbvJlctXTDKB37BEA2djnkWr5nOkzy-JYPUUMIYzA7m0VM-f3sxDAQhV9KUK6cVIpoGkpI5fSyGfCvPGbGvMn7mHB5K28ng7gcT4WxDncxaDk8t4jeRvRV0ycR25yOasyRI_9q2SOIhqfSbXZ8GD1ZiH8HvG2ojSK32mkXVk0-2rm8ubXs8uldcJdEg-6unx82GKbGyxfPj0C9WNP-6LrzK6clfRBkAFabBEJwM9t0S1SeEDskd65gj4QeEiIJivAqkayBDgQY3Lztup7-pckrJsIQ_QQN08WrxAQdtkyrRxNTd9dKP5wMKRWGbUgRzp7WHZTchZhz1gVAvs6KjO8M_Vnyqw84WdNFSTeNnOsNHiDMszJuMvYxOF-7-RE7Qae4K7lkqP5eQpcBS0cRacZ2xv0IhlEZIESq6bnVhYkstPl43DHT-UaeMZMas3W8V4cMBdBakt7UA4Oy_kS6pw-8_4IOrU7tbCr_H3Lp4ZW06fyy41G1RdWVZXraTm0onupjno4O3cTXOkLdEywkmFUcLLUG-c5lODLxxCclrOWuS1xj1bqDjJ09extags3ShWWJa0qBtezeahDMKn_FcK2Q4Z9KU8bXzU7P83By8chRF2WF40JMnxtNuMfkv5HBcgd4BPobVblZL3FG_snH1p6LDTxeb__4K2t74Xfk7ZrbXJUWNxSjHdWd-rsTyOwV0NyBbn-jiEEhCDuBzJzai-MxXrcODgCVIM-Q-PLV_ZW95iKS9mfuqVqisWWokw1B0x4ZhPO4QF1LDo8vYc7kwsc4TFav83QqSTscFQy8bTfbZeLnys2TeqCAXkCMovzBRR3xYIBSieiVp3LqIidnt6iI9Zy01g27-3mkDYjVO3pUEmHaY3NVwtiEt_-2xTQnus59YOXXAJCMMWN9yzUI4gBGYsROJ4TQUiLec3OXSclhTuYlh7kNzSpNjVJE6evL7AM2WQ87pc5n4eE9UvIAGH17ixmxRB5N8QUmOWVqvUTUAdyAdsV6NIMhjpkNdgL4KFhSCoC2B1QrdRX8gWBkYRCXQ-lWjBya-UH5yEPGGe0S3gEaMVd8izS4icHIiHdnGsNsNHzCTV9IxHiMpwdRjcFMF9mOMIZGuVJ6MYQlXf397K3izW4iLXYkggl_-PzUpe7ZpyYEBCs_YFBIgBsZ015nVxHJ27VTxpV7UjRyMAx92Eibmc9TUAgxm1O2lpLE24bHkibBHwKCF5biQOQgR_2YAIVLnFEGWa3XWz46DDdbP6KC239k6viMgZMH4RBt7XpBcbmdPPR4CcR4GvjxI4s9Z491iirjxPA2SClI1TFb2S5-ZTVTjQE0ldSrMB3RGPrRm4YwyL1lVa3gCaCTaQamlazyQFoPOcxawr4RdvoABJzN7MZnK-PWTVrP5Wn759PBOOLwVNhg0lgbu1nEItdsHjUV1iSP_nHajuospsnFXyaAjGjhXIqBPcNhdiCpCbcQIEMvHWvGfAOIe-DLBO0r6G6-Fi3C75u9ysD_lhoio7BR0CtjXtYOO8yFMy_hFAooU-153oZ9LGM9e0TZci6xxQ4FTNX0-uKnyp21j-Pko_eKhxXj3U7gtvv3nMPVyv4pdYx94FcqfPQqAtFZdEeSICSIWO8S4rgBOKkTY4POwmuIzQ6niQVzAq-J_J2ykbHeCLGxuQV9rzSU3FQzjNQFyvgt'
_SELF_TEST_SSH_SIG = 'kG6BVxnwxl5fxQNPlfu7phhYLEFyQtA0qSHuLS9bRo0889V_bHMS93s2-QRv2us422F-8bIFAkKoS_wjKVcGtIsNMuiOkjJBRev5XHztO4W30JYTrQ7jMEFw07T2o_U4pI6pDLMRgj6kag74vWEkO4ZsX0GycQnWto4-5sxM7NgRQQARvQbNRnsaykshywb_a1ncDFdr5qtcwNlNzuXylUuE9cfv6oHZ-5bqTOOuA3wYhqLQHeTMg6eD8YJZJjpYGB2CKGqLJ4J7OI0D1ao58kkduN5OAZ18KisJ28MtWcTb0aGTNX0GRM4-6fCHj02JDM7sXFrvY3pfrV_2pR8mtcUouVTRtMZV1e0CF2_X5471vsn5MYr10ZLO0d-_bqxcrGMmDbeU5fCuSQIsvkLvPT2mb2GjuVLbiwsgRD3ndnRNZfllGtfv2P2A2OEJXQqTMlDW6KxannYQmjGxvD2pwfTTdt8apP3rtPNXXOg6QhWNrth7gjjUounAunivZnXlV0xLQQLZyhDnycVlR0BiXLO9SrQjkerWmnJj8ViLeY5hh_ckwbUvC-N_jMN1qlNziFO3TqZ9SWrYg0B2e5DHZMo0OKrxC8GBxMiTcp5OH15F_MKgFvbguaHP1cuewwfUNLd_QKkf-bA4KVEVW0-2hjfAz8A8z2HtYIUCmsjERPGAO0RdFPln690EXWUufdjimMdCOL8QnBlw0iUKCm--wTDmWY_lFDnlb37G2FCV_9RHzj-z5DsEQK44_AEtr_44pm6w6SNM5WR-FpneH-mNHKn6LqJCB5a6C7UZj8QojW5pxPGi12vKVxbz49-l6PQ7s1weyhzjcGoOoS2ug96jMGh9vTumeLBbaxrgIb_cL-fvvGkEXBWoBxSLL58OerRbQ7QhCsH3vDE5gM6YqD2WOqaS3aETP9ewcd-kNramFWp_Ra3hduDmlNr6VYcVPXVLgpYKiRD0n3AucBuWwXTgB25HM9Ki32oeymt50mJbfZ6Sy5RGwLD17_GtjilvK7yH2B0NonA_eTyGK5T_WXK0RJ6dKGt7ExFZNzLGOBdaFz9i2T5dV50Eo1RlSx2oEbVDmuu1oF5VwOaI9g_4BKQqKzVw8ZKEIbvfD0KvPUfq3a64jibz8GRbHxapfoUrWWZdi8edz83hUgl5eSdSKFx4yaZTXDUBmi38tYmDN6OhzkpwCsulrQ_FU-CLp2UcLUpsdcTxK0Wq91R8IBxxGge6RYSh0NvkpsS2vahCJd0UFkpXlOKoKkAzPHSMK3DrdVxMJZ96miGvZ5NNcuW7lWcRkB0XUeawnjYZM19fuqcLn-xlS1LN3H69KHFQlv0wyPsYqe7nuUEeJSEAma7ttTRkrL8kOCIrdGekpVBqJcH37NwVMy-tJVQUOKiAUvWdOLO7RMJCcpxyxuLsBVWtYGY1WhroOPccjqT_48CdkCyYf-S1WMxVwEdyaZNllMIwfaUS8YGPkhvpE95jRlH_dM3ifqFurutv99NnzJp_9LYNellzOeNbwSouQXYU8_QzhPUIp9Vv0n_f4RWu48WqTQ5Bn7MyB4btrHbqssBjwoM6QSk_0g1Gsy_jkyDXbjyjZPha1kbDexvjNoWVrBOUz2o5Fp25LEfO4c4Mn-8zR0d25bB_4onuchcbM-OnoOKTayvwDb5pTJHjfEWMiSeb8_7G1nvUXPxbWyJZ9gwGlkMW_X7D7YsROpgKe8jKJiy7yykW0JtIYjllI82lWYK6UWw8ctylJzPtgggX5GZQ_TvsFP-BGcrm-BG4D4t2bI7qqUcq4p3EGXZZkEoXSkY7YoZJ74qX381nGhVHyhexpAifCKSH2voIiaLxdwqN0GdcYlrxlkwDRs7c7bsO4YZ4hYlQ0jYiRXnT1slPpIuCv9PBT-c8_FxdbgVLxtHR_O0-ExZ20qGpN0jQlBRXKGG0HaLEpLM9i_xlRKYY_09eB6p-Ihkb8ZDyFTnr0sAFSyj8SYiRVRhmmmncb5R_bBWFb6oIe8p2cNy4f799MtlzFbkgSmmIliPxlSx8TOf55CMQ2MIS8_NWkMAkFQZEUo7HmJ_An7cH516RwQAmcmZhvtkKE6B_cHp9n1RXp7VRjM9NRR_AlWolLuCtGB6BsdXCL-2B8hzRB9tLL0hlFf0ncz-XP4Uy0ZBhhE0OTSeYIwLP8_wgjaIN7uBMriwUmbjMwWxBTV7lGmeRbh4zzjZeHlIwTThNkypv6PibH8RtNpPPBmwlW1ThLAWzU3abVkC7ZXTh3Ikw7RGD4TyTAVlh3-67-hLAq-Y9SJWfARS4Kafplo_zJ24-8fj0rFhCuUHrWQRhZOUDfm9X5WJOOoZ_HZXqm9kpsAvwIwRn1E32yDqqP4ADvq34F0JPdABN981413OL8UHVrILBvNGzq8WO9itSIAqDLm3xMTX8P2ThgrvJU6u4JdNzz9B5UDUQrtim_oB9clQn2tgacViJhhL2mzP-P8sjTTN8nNTUAZizTxwCJetlE-7Y8sDOinTw8Q1HOVzYsx6kjJMcrstrnKlI5NnnqswpsIuahhsPVwXtTG8SiyFqqzKixZA1CXzvT_KHgGvppqwJvp5U6dNJphej2N2uSw97-T_m90Bs1Zm1lNJyNEbunEbR9XiNGN1eGyK4W8ews5g2Y2SldigeUvVK-3Ohn02YLDosIA0nUvcwFIU1uKv_0jSdy-m5WSqDbfJqqk3a8gnXMQLiRVlrBPRbDmvH7lN1WXy9Bnm4z2aTpEsO_7JktssKHIZ-evlwZA2Gip3wZQybWzOIGBDJSiReBZrbj86w55kMnECfILOlbyyoS3PnjjgFNDwhTqVAV-CYgRmjD6JCOV1xrxtcjnTyKIFwM5vjSZHq5JfT3FKInm299m1i3EydF7xo_YSqxuhcQoAB8yzYn53jad7_NTDEhV74yp6tLUXeAaDB0C6lZTjCNHM1-x9Y07Jocvs6Rb14xN8la10tjEnOVR_PyJOikmwsjYk8ykUxzRzSRBPSasNeIcPtPkDuaJA2QqszGoDY_xEb_PxrqERkOoS8xvkwIWhfLGiz2FoCaodFmdWHiDw-K2rjIhvMQtabHLBkK1e9pWEPhOnk-faH2jhJYGzMcHbSw8gbJTE7TmaBlpmyu8ILEhseKy8yQUNXW6TI1ucVIj5LVm5xdZWzuMHn8yI_TlRsbXJ0d4uSqri5utTY3urr9wAAAAAAAAAAAAAAAAAAAAAAAAwbKT5EqlU_1UauRDcdmDJFA6f1ygyni2zINSm4XX9d3bi7kwmfXAIjX7vvFnFuSA8hbGALfSasjoKc3_zME_3zbJkC'


def parse_strict_evidence_bytes(raw: bytes | str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse RC1 evidence strictly via SPEC-01 (no duplicate keys, no floats, no NaN, no null)."""
    return cv._parse_strict_json(raw, forbid_null=True)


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
    if not isinstance(diff_sha, str) or not HEX64_RE.match(diff_sha):
        errors.append("missing or malformed differential_digest_sha256 (must be 64 lowercase hex)")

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
    for impl_name, entry in sorted(impls.items()):
        if not isinstance(entry, dict):
            errors.append(f"{impl_name}: malformed implementation entry (must be object)")
            continue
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

    # Strict SPEC-01 JSON parsing tests (no duplicate keys, no floats, no NaN, no null)
    strict_bad_inputs = [
        ("duplicate_key", '{"type":"curator-rc1-evidence/2","type":"curator-rc1-evidence/2"}', "WIRE_DUPLICATE"),
        ("float_value", '{"differential_scenarios_passed":15.0}', "WIRE_NUMBER"),
        ("nan_value", '{"differential_scenarios_passed":NaN}', "WIRE_JSON"),
        ("null_value", '{"extra":null}', "WIRE_MEMBER"),
    ]
    for label, raw_txt, exp_code in strict_bad_inputs:
        parsed, perr = parse_strict_evidence_bytes(raw_txt)
        if parsed is not None or perr != exp_code:
            print(f"RC1 self-test FAILED: strict parse {label} expected {exp_code}, got ({parsed!r}, {perr!r})", file=sys.stderr)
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

    # Verify per-class matching succeeds cleanly on impl checks (only signature mismatch on modified unsigned body)
    per_class_bundle = {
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
            "rust-core": {
                "status": "pass",
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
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

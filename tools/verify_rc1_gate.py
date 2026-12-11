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
# and OpenSSL 3.5.5 / OpenSSH 10.6+ (ssh-mldsa44-ed25519, namespace="curator-v2") over 64B H_tag512 (DEC-28) for 2.0.0-draft.10 --self-test.
_SELF_TEST_M87_PK = '7ngAm-FOlqLy2_ngWMe-E8oDnjil4sGOuGgGorM4LJA6iLk7a95KLEfgxe_kAx-dags-UJdOYKd9XzO_-_D3Aur1U9_lh9NRVSIkwiAF9S2ClNo2fPjPZ3b0CFObIr8kgxw55sNkLXSI6ZylxB_9hsilv93ObfGjd49T6eFUiMLIsozzQYO9dxOk9zcYsg6LNae5QoNmAdh8wMM-MCCNktnXseHA4C0yl3Qw7IDzcM6ogsssapN-FJGrx-W7JO1ARDYYpv8s7HTb38dOykyzQDQXyrexnHNdgbp99kBwtx9cg7wBEHT_G26Y7g7bfr5o5dFmLsbcwy5VaJ7rUcyUllbKe0Zf5wEzdEZ6wbRJcCecg-Tu4DkmLthqDA5SquuDN8qwmXewlRuvcZ-FlJpLcu2LQm5LuOWm53hheu-Jp6VJnSS92tVUx3P9A4QUpfdThTldNbzJgu9E71CsMde1cAJND72B_waEjmoFex5AE5tOuNB1k2LJc-xRB2OLskMv2tVn5p9PWwgKpZ1UR-VKD7AO0rgx7nYHh1ONif7G8wijEbv_HYd4vM9-CNkPZwsdhSQq3dOVjCtzh4mnLqgjQFubH_2uqO_G1ugfZMOUAsVCgmC7DMWIOUeq1RUdxRmbZzeEeLeeTFP5SVNARCqW-cnbXr3MDS5g_61-vGI01coOZHGL70cP1KNOezGBptpErPbC7JSzHgAVmfmPfCs7DKCpsAYvWiaXjT1AI8S0wo1oogtxI8hBGFEIfmdKtEPL-BJnT8OIKw2dA87EUZcXsub-_Bn-JE942mVAvgQHKfHJh16SBO1bDeBJrk_2oiyI0TyAIFm3NZuesKcbj3R1GipKm748p0IK23uICcgTlr5OvkRaODOx3d_L6CCtlSRIAvcB8OHqR4jGXSCY6EH3PEf3r6hlH_Drbxaqz2FdTQq_EefjewwQ1lL1T5d9yppuRHdmGJvU5sY75K71m9pnlLYgV2r9l-VpEIVVYKB-K-kcU3_eNq5z4NxCdfMDHyUMXn3t8A19eHQ6UHC0Atgz47PDirscNMKY6AwGDfYRRRoRFfGqRGKLj8e2Y5nSb7S8kPYui95NYNtsFLTk1vYzprIDnf1cU6101wtWkIPiP1Ra0gDMDKf9Y8OxI90HigyrL2TvcXAB-MIWNyOsoQoFV6LYLMkcNuDsB1B8-iK2jvtAyLrkv4cw4AyYhqAbNpnsxO5tkkIafEFdXdzbupd-k1FPmfyNeCRUSoAx1Ry5SEkFoMFtS3xy-Uh1XKfMy1jMaSnJ6hozsHcU-Xi80xEWvisbY9ij69dZN09oPAgbMrnYVZMtVpvK2nWfyWu8hCDDsszOLXwO7GXaNZcFkAfjFTCMOZUQfr14GB54bugdH_WyBeeZnxVGJ3nptIMoLD9iGVAFfN6xi-suxh9ZC1rWgkcWNe2HdYngioMp7XXoqgCujJmUbnkRKJlXiRAENft2lia5W-vzfdiTdCVbIVhM0zA602ce7A3PP7MxBBS_dkhZXw_7IQATZAPmht6HrVPH4F8W-oVwZJ5eo-FPDGrXUKsH52uS0BKytPps_9RhACIWSNRm5lvHNH6KwEOcRUjsrvIsDnAHys_N1rFrjfUjmklqnOTN973vB8wezWBNV1Y7inM1_tteR0Xs96kFJY0XSmUNLNq8Tj883ypyNkgIpVsBvTqRoEceXIOUz5QtDlDgOqrXztoFNAfhB02ZW4b6pCEIdMkxi76JUkeugheEME3NKjyRQenTb1sd98DxS_mpwIy94D8-QayisQsvbPfOVgWCkd2DVyUjSEJRFlxbES2Xq7RpcCiYYnVxjpmrugvoiQbI5pNQZ-YZ9BbsbrGR3BZX3nAyPE06GXnaMTV61TAilO1OwaxvTonuAUIK_gQEHeZ-o6i6EzUELjE3QgBIhVRRAkvuUeio3OrUfSPzL23ihVDjZv6GDCz8Ir6TfZ2s9WPxO6c8qigC9HKeCDF1WXzfSaB1xpoT092ypUqbX9lM6C9fZOqzRU7qt3vG8vMVX5wPmJyL7ICUIKWFnhByzNfMKzFB0AueYtXyR6INnhp6J796JQsgi3_wTklh2OrThcucgrh1_WXoOwsjkWwri0K8xUtU6a9bqgRodE6s-ACvdF6erWIQJt5c2KbVJ5znQd_PdY3f_fwmcNyPeGf_Orjh_pA2_YGMUB3U3AmcD6ftV7b6Ufr0URAXbXraTrSLJn0raAv3NkYp1d8Xyk3vJQE2nP0eT9HQOY6mnOclfljvjaV-kjvQmj_CerzyHEfMGMM4NqGZ_sRK8CyP1TLckDisTKZjAH5I03p5uwrnskqlYWpxKLD_HmVjPXsZyHd2OwdnjnATzXrN8cWMHQvf07haFWdxv7mDjNZ2J8TjMPQUWuKtXJzj4hVEgciTTgHoMkE8FT6sV-3FY-YDxC5vxgLjxdxlOWmEW-HR9iNcM6qfFBRe6akPrGE4BTQAr86tuh389SoU3T44elWI4XX4Cw1ZNSmfXF0iZE6potDou4CTRA7KCn5dzwxTDRvl0MQTTUVXc-Iv4FUavQ3fJdPvQte2jhL_gv3m-TUIPtFXoByt2s2l1MwYH77ormkdXuYj1rMsLxWBiNqibhP2oNoXzat31rAf5azlXUzErRCZdwa_91mt1pmpyK3x8i_QUwot-aGL36NfO3yZjjI6c_bOeF7nP5XgOr8dQMVDpPWDYxmA76k8lMyXHuNZ2VAKQmtq12NA0-vJceyOhU5KfnY-WH0x9tK2gX648IEZFN174KMN3KKx_AoMTkg7jkcUiFNrRmo5XHP6tKrIq45_ckFUePwcTFUG3mmJHzOQBCNDSBW90IH6mSFYIAKwWqyykoVY1WO8FOsJZv-8rxE8fHj6GGkrBDWm_DQfsV1ITGTEu3QeX8HxE_fE3zPtNGwz6ubj1-ks4i4rZnq3fWR3HwfNQ64WXeDRvJM6L-TG9wZ5hCFTzEdKdmOjSgm5gX0c4ivK6B536qZ554gNCyHcyuy_aq5nYhs_EM7wSuGq1juHP6I5Z1nl2f6DLWsRdu4ubL5V4NK9yF2jew3zUVuI4sXQeFTHA8cmxDmYGwmVMGDkOZSUOK5teGE6auCtby62F_XoweoaDX6OkGJiCFrzzrTeimgycHYTbSWcV1mi0SaMNT5jSwrhlfZ12epfrWOokKY-CFnzNAB0_N1TDFIVYtqbWWY6FJ9pFxU7L2xlWHMoRshd-DbH89Fy0tfaCiFl3JStdC7NRBxd-WFDNohbPmm0rp0-msmbROe4pikaDeiR6_nJ5qJsUoUdm2cDXlVqD5-QVEGoHcoVjMg8fCs1WeeL1wyRtfdVG8K2ExipXHarTn5N_AX-Hj4ZMb7QS7QO_nWgbvCkqRxbQXHQkV4fAFuwrRiED4_z6WnOtwLGJRDzQL7M3Xl5sfcM2MinP2d1I9C7sXYeBalnlmN2S_V5g_lE'
_SELF_TEST_M87_SIG = '-ZLgcO7Cl6I4JbGL5q6vAA6bQpa0v11XqvXc3_NOGMWCOMtcj7c95l81YUjoqWxu5nvQ8Xc8w31dkPmauOhrdBhdkO6Fdt1UOHZ_OfxQdjTgHE8jfFV-fNsN9j6obRCvZVbckcv4j1tIO0fvL833_R--nn2A5hVog-fje35CR5Es8QFEsrwm1GvV170CCUt8lxi9kMZ_l1DkI9KRSwaXrqTi5plVMBQt11PxYdA8KWwM-XLMahqc8noivqAPu1Yo0QYu-4Wnc1-apsgWg5eCwgBT9FlKsEbdm1fL-BT4OixZfTVDbit2rQFivQU7ZVCJ9Zp730vEe5l-jozQSuyACKdg-dWOH0l_cLuqaQUQUaoOSP06QmHPwl9IVUPdCBKaO-wTbDbqY3hB0-aV29gJfGEyqquFkVoV4YKWMBRiDq-zRf4w4RRXHKr2cUfU1F5cW5yqfoRquq4msNboztvz8c0hjt337vMUU5hhaO-J0-hMRdbF6fTaG3XrWXtWkYFkXjyB67Pa6g0f8c7KmZpI7d65Eeh96k6_C4BeKkwLyYzjTRtteYJIO5o_a7AkQMivlIzbS5CGsdV8DciQKjjVKuhEHMTH76FU06Li539ZvZ6QwqnHGR1uSDOFp_yKZxZaEsAgGVVfJLMnHK8zIQ-rJnZewIj3CnNNIX3BOMCoINUhvd5u4SsNRYMDMRpq3Kb86vkdeYQnVYIRMjwh4i3bShnVxgsH0fTPiiI9to9B8qAWtoaxT_avfB8avw2r9IsC6S74WQ66WxKs3yeBvhY1ySqMUP_5XNsM98s_mm3JWABpHVfMZpjhjrgEZmzEMk9ILDmF9kkmPC6RZEd23OTRd_7Jp_2HxB1WT7C2pstnfgEXbmrtkle9IOnCDF8_cHFcQKgjM2clIqR4yz6ZF0s4cMT59omSLjPRhkrba0oYMiflUW_U93wVNiMPwfxdbvpT3QX-1awe6zFm_WJmZk_qkV9kUQSTiwMEQSZyq9L5SHsAQjYhS4QFWaHYpMYAcA4Uk_kxIwo6icsDmgqxywQQLaOi0UxNX7QGXDVkzuer3qS9BUcL6bVCuz-Vhf_8nHtgG05mo12lPz7AAXkkf3vkEufvD5a6LDp8G4QBMZtM5Arrxt_9Hbtij08oa4yHd967cm8y0XNHIO_ICYy8LTPFP1jWkF7A3NFgFsJD47nYWPAc89S3__MiBLIHzTsUOZ-yRg-aLmVaZQsj9l4SMrfOzaTd5PxGskJpKcN8-hoL7X8fQjqu2qTZaYyuUzthQmMn1obIbiYs11tvR__kV3joH4cVnFUSpMy1me2NuqQq1LCw4tqOqUeVvknQVZV9jNBVPgy6kHthKTWVWovgCkpr0F013F5IUh6fReciV693QaoqBNHy_sYj1nJbnFC7wkiNAgV622Svk9VrtgNCM2vmyguH_xOgz12RxI0fecIVzs6Cpw32xrk7tpNded1vaTrjwFKlWpWvLkHFPEGRgRsraib1cU_4_V-JxkQofQbhuKOxf8nBwbDSeXTtLK4nUt6qeEv2GNW6oTTM05QqXVsR1E59SjpopLptbPVaJvHpyiCN_xakMGvDS9uOI8YO9bDMLF7CIgK12UYNDQdAdWDw_fLNxgXb1U2QAvPc8Ivk4VEysWnkF2EHCBPsAjhFog4Q0fBD20zOFUS8yWDL5H7VePNFwilPupcX0QPMOeioKmPZyEuV_QG-hozbCY7w2urKww1BawiV6bJyM9fSQh9N5ReD09T2hrxBOUjiaPe_sXhKeHW68YrNKKMfX-RPRiPIMbaMJ0VK5UOUQ16rr2r7sw6I455Zla51vAriyy8H2PO39x_RMG9k6hRhvQibaEileSxEurM6PQISouTJ0qCNtzRxGt6LbGHveG6OjWOSZGG48xV30ypIZxrJgfqCXT9gxlmQE88EsMQMj4iYMMT_t8HnyAufNWNygQreVmb9cCtNPsWVuGoIe-4gtfxe-g7w1saMSVyP2gEONVDkn0w9e4cHyAXH-tJjRUgUfJgeVA9kfrlpeVpUJJN333exV5rKSml-M5aY32IA4n5ytPnUfh63swvhdMoA6yIb_id8AbfT4m-yhmUH16u6k56a8GIr7gPXAiEo-2NhMrgkOMV8OxpZilW61t-QcA1xgQdCnPeWS_jlXljsA8fInKm-y9c6kRKMZe1mVyxyI5c6WQ8fp6qW2WxOQKnu16JpOAaM9jnCUgXtiHEQh7WDIdN4SdRdRHUaUsF1bxdsDiylpmtGmUfqe537Mb7cznngeXxIcPphgP1EBFF0FK1ACin-0Zq2WMaKl3LxsJpHt90FXn9lZCHoHnPU2OCbnd4hirMXUzgaUAyIKI4bkvq2cOi4Hc_RRax62nsEiEC_ZaGr0rgiSLKQBuTg1dvjJhlXV905qCQ6KoFAH2NWWFd_DRS70uB_WQuPk8uC9Fok1cZ_4iH79Wvrecl1nyOxqMNXRhps4IEQWh4qRpTTku3b7iAcLt-dd1oZCvOF8vV4d4m_VUNNN4PwMQ4AuD7CV5MuogfolYkdtjWh0DE3oLJHD2qyVm2Hi_185Qytdp2Xkrm0KmLrAPGQDTutvJBEWX0LojZulwMPfe8yQ752afso_-tEdo5BSetovPJ99HcgiVnV1beyySpgrMH2UzMcFyNPJ4homp-OlBJqVJ7AuIs2df9lvXUD0zRxby77pILtQnT_TaeIX9G7j9u21n267uBcOlt6SPNHBs84Wcxy0k--vCnq4JuA7rIaKOwJwYiBYca0MpjTpEA_J-_6K-5kHGsgRAxDooFUUOaLDDtCeHfrBu38cujPG-qRfe4iIzZuoBzzZP4p3dMykemPJmP3BJtPZSm44-pDFH5VCE6e192CmDv6LxF4K4J6mStsGL1H9hw83eh1jl7mZgNfOWSyiUt2t2tRjWuqFmuXD-N6PLUZeRx5fMNO400xY-tQZv4BdNgbUj36yAIp4NlEW8sDMJ72JA9autNoVvNaQvLnqaZ25GVQRCVBYjtG363t3Q6B5TQkFwrKE0-hmOhs5Iz8n8tQlaAotWJ7XWtSnFHqayXxt1H83OA5Y016cYM26UuZd3F8tZJsTwKX8WQfCLU3EaxEc9FMpBwShOFpDLljEotL7iKzf5M_dZ88X-mrch_B4hrAlSeQkeEd6Xah0o3hCEo7cnN96x7B8vm8bPwL4ne4QongEWEY-HKQAa-c8payfUyFQUOsXC4HvXablKp1v0QrszfDryuzW-MMyBxHN9tdJSb3GMh1zxuEiGGWhAvcvRMQ5pnpp-H_vsoeh0nmTMS4B-BT2D0DmCoKT58BkE4i4Wf4QZi9bKFSB1iKO51exwF6KpolDeoYpNwxokggpJJ76dXS1EyKrbBGMZg2PgHNPor77d8YhYp8Ika9ZkryCRP2Az9uV6eFwZ0nbHVigDxgd62S8RF8cM878LyOhSsG9RkootILMgtNnVrEd7hGdumMX7XZupKVeyLHMbQ6ShfZQKLEse1N1M9np3CTi17_vOB9TT4Wwyg80sAcp7WJOdnZW7rWhsWlyvIQjohkbpjQP_WC_6OjYxQ0WB2aW7xuO__3uFnEu9sfHhPLa6K58Qev6wpTTopGWMaaXT_Gesg_YuhX54xKOzs2_EXWA16D_EOK3xG0G3mOD68dF94flZFvDHiJZI52pKRWA7ta0dWRKHBRFyf9WUTRNcXCapxF3cKJnnyO-nYDEfAqtBxDpvZjtlh9dl2DiO89xqhsRLlzjmw1JtFbfwzsGTymAAGSdc8Q8XYu6QyW-AgroMxZBOd-QnxQ-X-6fe23bVxL4Vt-QBB3MmVB6DHSDhkeunEpNYxY2P7IteW7Nwzya0sEDoArXdxIVXHFM-LKYsViMwXNWpQGznS2DexDZZ6mA7DOwJNqiVQP4gfi4SLo24SZ5D40BJpTn127Xt1GUreHH3-6egp-wyAa_4Hz4hNSNKenBFTU7s3OeJ2z0XGNKLrsX3XUWnUI4cSmoJrBE1XwKmSkQRM_v93DK9_ToPFZKmNaHpEB8WDWFcJrWhVbVkvKMBk1OuWAumaIhfnDvQxZqIjEv3hGYS-DqiogihxRc20XfjkYbbureMqPLifGLOSLC98ufnYAAqwuSNa2cpp_O5Q0gXaeGmn68CvLN2IEWmkQmR7Fydrt1lJ9gWFKxWOwWxHRNCOnKgUEDxG5IK31g_2ZGRwr9iH1GmOL4WuWCeoQGlMqNbKOnbj0W8WT0_Z-bY1XJIRcN53O6youXb4YuTjFAJ1ie5W1bB-GOUGblFY2ZgTY1ceo2LN2dSQHLCoNhYIs8Xe0ffd3pbBF46Gvm4fBxl1VxLVrUxPNNTsTGFXG_fTLpm6kyhqAQrqBH3mbUFNo1L-AHWLTlp3seUL9olnjROWhfcctCrRKuLXWCeVoDq_hnz8xtuaYRKYw02R5XkW50ywVrtj7fUsiZ5Swh4aC0tVeRv5YWWYSsPfIhbfY0NwyNSDqHYgDos-ie3c-ppdpBQad2_G7N1TkVPFvr4_UN5EDEZmo5BnIw00KtBJ4YWAedhWB3ZYntFqL7Wrl3p3coAW06h7_aYdXtgvFFqcrauTCMbZBv-SL6mXrH4SzmrEjm0iWwopsrmNPdpMDstkAk8JpURqnDmuje0-Xq8vAvT-5HNmXTZlu4d4dLm8aFkFzzqh1cZ7nqhSTRo4SzHwqBZ3baP9ZA6iYurEZ_mCwSgD9po3Iccx7m5Uq75QDYHivUx5nJCDE44GAdhmuXvqDUY8b1IxUY5T6iOud2Jb0N7Jcg2YJ-tL7SdD_VSPcqwjtu2t-jV-pevfCshiRtaVTlUJ_t8PN4QA3PmrOsHfzYvCihYhUz7M0qwjT_zVtBGANiLStT2-R0LD9__KtgDHUHEp3j-P3IwQxl1-pDNe5U89DODPqy-49K72CUHp2GXOEdXOEIzxYX3xm13yF-hyFPHqptbMr307DGwAHh3g27cTVy-S5KXhx9v-cifzs0e5EVL9F3JN1HMIPu1wCNND2OpehHlNJd4GCxYtJ_yK_nOiv6SY9lTew4rpHQnGZk8kjk1sNZLu3XL8DU6PYn9A7OAB7tIOVbzdZ3MfKxd4W29Jp6M3MZ3VzmkV4997KkwIwdO06AcY79YH98Dc2ypq3ZZrGxY8j8J-0p-Sbh5Hr-QKR3Cbl7b20w4XjlynJpJtHPMEv9eYGHeM9w2nSDJicCYbxf43jDeFUbLOMzyJkmYqjkw4EYy0pg6xQTP8GTWQNr8ZS6F-xJ2LIDuVDqGZ4PeWko3rfk2dkUwcyP6pkoDlsrpeDXer5AZcaSPmokAYnDg_li-sW4ipqjnZlsbGijf45wc85F7ujSsH7ylrHdXLZk_z9jtqREDa0tLT4x1u3-EMyXS4jofD9FutwDf5CN8HcVuYbizu1XPeJE3RXmMEO7xsXbeybTVmW1P2k2xoim8LfI0S-5_dq-ZNZB7T5Cz0OPOGQ9CRaUyRzxh2oSNhznO9p1eri30T31mt--tAH4SbQQq94QxktCSpaxETYnBdGIlQahPXbyJFSp0mZo0rowS0UbSn39bCHom5-b4FD2Oa2mw6hCP5faqsWwVljH7gR1N1vBtnhbdDggwLRTAcFdb1nznY2CtBiIXMo35p_M8jUdI63Ap0p9b1sXsFzMLUVc-Yzv1howoOeyosH_VkM9rNTxgXZdsBZmk-yk7hzc3kxiV8_AyTW9Kg3eaG3Uu1w04kM_AOPQ9o5FDQ0erIaJNw-lv33TYAHBBUWeMyhhaNfBAleyEyX9deWNzzBs_do3wSwpqZb6WpSPH-OROgm_V2Wto1UM03yuQOeR4Y_BTK3lUKTC2qLwI-9g2u-ztWokUxh06tjDKoMRrAcK6squol6CQ0f69KW8FYJeILxsurIGfsVECax3SEbl4TuAV3eqQDdCTH_K315Mc2qPo23MVNvyLORjW2M8ZxjeL5Xa_As7B1FlpQJ-hNAx5M5KxH0bTdB1vdp_gYwM1i3YzYpnx5rarK5fJV5IVe0aCQok0G5sL6v6xij4ngK_DemmNsMaYgrLqO-mEn9tudIZcKxtzIWLFBbdNlQmsbUC2GcvChcdIe7wMYYWX-Dy8z3IydfgoWRl7j7EDpNla-6u8vbMFFTWGJwmq6yAAAAAAAAAAAAAAAAAAAAAAAAAAAGCg4VHCUuNw'
_SELF_TEST_SSH_PK = '5RLtx-sKW-dv56X3E0vYmqFfdsIXE--d66Rwdg44NVzjJ5NZ75pqkyQYiH5ZLGB0oGm1lH4ou-se61wC4A79dNLsEY-H1cumruoZc2G-MoXksjcgtbjPre1Uf0XqhcGPSGa2AcvxTHEZviBBJScWvLJnpVAfREv_hG75nZ8KxctXlG5EUiXTSjxPShS6Ag6oZtvVwEQNCJqmAVfHnMQIUFRrxZpx9hlJYDBPW5ik6VPAIQYlzxL-fgoCfhPfIAXC1Ufpz47wSKacBI9gMfMdAZhUHiGnkAyciDCmXZ0nNTApzKYERUOPqDSGrBICFiYhx0sG6XyydJTGZ8vRY-iHfsSFp57R1oaBO57vkKT-pucRnYMkZ15284cLDGIot-FuanBH8g1MFIrJPyiOmuBD66t6BMw0b3Q2CgLE38Lb3nGwYK1y68788OENQ9CTo9Qnp7Z1mfFyckl_L81O1V-qvuT8sBad22UV82sdMpNYAb0-oaAYJQMEvl2EtKbzSVdrLvJBSl5oMeeDllI3LzOtzMjvOiFc_aYYPscUczBu-Zm8BVOIGDmhAFtKDuqmQARvsoKvv54hX0msWuNbRksijzngkiihXt1tBn5VhqBp_k1HaMIxplHydx-upTWzZvxTbNc9hsGbYgV_GH0fHTGs4HLdDWkJYMgvVM5yY0MCpV_yqJu77MmNeGpcMZFHZN5Whm32uWcMbhVgm4kOqk6YgUXxXeBwNH4BIiTtdPe7ovpk8Xd1IQWz6OhT95ILp6Kl95BXycUAjYY1a7btO6WIjgzwq_zBVqRluHKcziFTzFWZ3Xgg4jvs-tdikkZPozI4nOM5YvEFW_td6GenYz8sfteWqGVDwVxgPJnJVspfANlX7WAb3JSwKs8mBxZgM5P3Pcr8rNt6h4kFJpU-Mi1Gf40LO5EDhdw-84RJbaNTS9Wn8IiiqtdXkGoBIic_3vm0UR_teOBSmbIxkFe8Yf5jacnbosUMW07DDP-ECvCkoAP8gntMJwuOI3amnebE4CDChNsazY-mj7J0A5805KX2T9nTAXOKNdAOQ1COvngIAkymRRoUGP5WjDJECIKWIk-gP9Ic7f7uLKFI1-6-ZU-fwfOYEOphmpoaYBadsWCtvUPDIMyKleGK4bzXrazedoRfUfRSMxnXCzTzgPd99KzV88koLIJEeEWH3bZ_UAqsvdAPE3S6yKPMuVE-duSBLqTTriBe29O4gqY90jSvKv8TlF6GZ1SSIZOWjVK5wuE9CQ5C7LwcACPB8wgxV7Zu7EnqfyVFTG_uvVZucU52vy-M8EB6ii3sWlM2rELg0S9yPcaRNCt6s0bh6q8_aoRTPaaZm8EdtM3Iagb5xz2EWjLA3Ac5XQyHWP4YtrYUMOUw2SqB8u63gGZ6hC5CDBIWXVHxI8xtAnYM-Cfse_Cn5rPeWiHi7CfQURT1Fwi5n92S0VemVZHbboJOFQIFAoqnjanST7ks0uNpFqQWn_3d5sAMldCBSDMr3XR-7aju49jsS_tF3CoXL2RdJTlCITR7h4DOHuKjfSi4QmFlngWmW0QebyGLspDQOB70WttMQRxAkO5r_taMOGCMjuqBR52Stfgu2TCobMab-rKDtiwoMGsp_lnL8haU_os73QjGY-umQFYRYd0Yg9m3CWzPsXPdFdYC-klPzGc3YskVIu_rTX3DeC7fHYSzZZpPZzUQoVgUT4o5gei8X_XCaq7MyxTPbAkhwsQesVaJR74TSpImToHEy0D0kxCq_1RGFXxCLkHJ0hQV1GfspAuCB8mddC4KXshO'
_SELF_TEST_SSH_SIG = 'UWKPoq-8EhFXXGCUWIE3_cu_LVo5d2UXXFTqeB93vjC1GDac6TDbIjxp3oij3cE3E1UKON2JFslGIubt-1irdfomVYdnFhNPdNP8G3fpuFl2dHSv63CJVkrtqd0aBJlZtCi539bVAqJZad9cxnEmdJvRYok9F0OCPFCiQu-iXOVzAu94EP0RIR411Bst_FiH9w7l-Pd67XXOtLx_7KlIHt6ZZ7yASCnWRXWE_IBHzjF4b3YHHaV6N70BFoFi8BWFE6PdcNaUgOfWjzBRjoswEblu5iWl_SOC1o6TIz8388Y3d2yTeZLs6kC3IHr9XgmHJRVN6ErmrPEXKd7fgG0eqnwswgHbBQBmt6SAyAZdVcjMwu_cOzEH3FCYFgyqGG5mpgbfySCZjop6_fw3pbLlxWclsKokgWa4izCpVtoH8VMCulhuCVLiY59h1j-Ptc9YX0bMmSzLFux4OphgqPFUmpAUwRX_YylyI8f3qb2eZpiA9Cjk0Tw4Yq1TX9llRuYaphhYizPwTjGXwFbIvOUTzQjT40IxWhingived7Rg8HRfzsUHkoSGHdCeSeYtlEQqd3izDPv2nAOIyBBLxhnuY-09_j36R9vUcQybo8euGu1sDmQJLYc5Rq-ViTxn0ZeKMhrWm5riocRSUvo4bNqo2X3SEjY9T_G_KWPwa-Vfg-agaMwzRD1-mBKS2VNbfKMVXmr6j7uWcKOVUXQ2VJb8DxSWtn1NYey3e4DIyb5Lxs0RXOrFt1S0OtQ7dmsX_qojH6q65SECMbwsQWwkLriRIUgFOuyWwiKkl-_Xqkpet5Yi2MpQdgzaqupMrUgEfAzr4XDwWoDySXyeH8dMtQku6nOWTzxhuU7nUKBdlPZMYmesH1-sxTG0f5_sTVJA2I7Hd4_cTKruGxrVWw35Ve8PYhQZxnvxe4uh0wD4vMrpRFpiTKaqJMx9ue-N-sn_fyGTQD9RcCL_dk4ozj-MjH1Sl9EuHn1j4r-2gR7QiVZFzERcE3rWfOaCOy0-zLCrExsQ8Qewbb4F43GUx3OUCBYCFKjdatNJH_O2NEgjCXWryTxIwCe-md6TBtNvIhU6YtwO81UPIogfUBGyPuZnIJQcKxXDt5UzSX0q5Y-Nqk2Mfs6k9Iuf21LzmZ-CLlqRhErR-F60FZJ4tuEReBn6gnFmujv6pAqtYcpqyPTdJ_bPIjSKIiBialK1xWWhQltQKnZq7dr818RXSGyAoZPfWOnk0x1jSZAjgUto5ntWxG0HaSeiocgFIaRMipAHBQY95WcVOi4ddJoRpEv-C29_fWaPtLy4KqkeDBpDdtG8SXzXdEknnn_BK9rYs6dZpHOxOfwMH5P_F7XoVXNFe3rmbdwtm4t2NV4qyNAaug17Fl29Sw4Un-S9z0HyQw7CwDSCeIWyTWzudHtjHL5f9uKw1MnlW3uKwZ-g9RURQO5uDNzHSrLXTH6sKD1vWu2_6V5Xkcf5D9FgiZJUPo2m-QUgtH_ipsFBo25XY869i_IiuQCewE52KnN11zcD9Fk-PgcrC-trXpnbCSOxGDzzYA7ZX1lZiL2KzhKBRnz69NpPgyxNJCUiAet622WyY6eDCVhnkJHdggvTclnNhIXB1mOsCptB6wxQw69hDuAJUhBywjmrSJj2TX08VKZm-egeTwhTjST9Rh19Jkt3AhDtTzHmCp66xyxUj_eNgOW1VkfBHNKKdbz3WjQXnvYJh_EWBoR_36QCzlI1Ywdzi2F5dDcOxttBRVy_NV4cbyrgrXTJ1iF487uUFnoazggMh_AJCxjH3vZKG-QBHYg0uHsNcl68JySrfM2BwgYS3xt0ya77NIrzKmwmbf_1UasD7W36iEUqlgW77sRRVuG8JLHhuMtWALpTcvQd68w3-sO2olzpnyyEsGA213c2whJwrLYsAPeg3T5k1sez-DAoeNX3FD2-al0iTGn5doJ8Sw5ZP9V6ErGRbQIAkg7MHvM1Nq1F5wPKV9eUro611fqEbr9Wkd8wJuveGjR4IDZEIw0Lj3TB8UOkdSD4F52AkC7QkywIGIaHB9Yj4a2WP9fOXQ59vLYHesHW7hGKbkEf4vYkxmaCQ_hcRajto3byVgStS65OYFg6_gBxzz8K2sPdpQ4MB__5dO91cSE1i9TraGpMRWj3_Fi-vrBYAUR3AxxFCldsPXB7e973oLg8elGZOrSnQPMHye6lpgyFJKd-fv1lZxcyNfgGFcCokk5-R2Vyz_CtGy37niaF7o1RRXlbLYDHpdIBCBofYlYqY9xFe41d1YEwZY8JhiRxupovBoOWILl9w7dbPgjvIxWi10Ori4lYjm_eme7m6ZZKHIvLI_hI6kzshBWOX6c8JjlmctW-KaRJRePOJijesq2dWnAhGBgv2OZMINCuTk9kJ1oCYXPpfhtgVRBa5rEztN4MVs1037FnHKz1vz6zolglXI62_a6u2mWzejK3nvg2ztwHvZnF5ZHJYRo5Cl_zS3ByppsSdi3qxKsnEvsWF0JuAfEaejd1b1xW5S_r0Q2IqpNac7GOgju5WbjzQVs-Io1mLCeNSGUhquzO0jH-KrZQWsXq6bC0f29H1_cSAAPBfiu0PdOfjtuRG6V-gkr3ZWQ8zQk-ky-kTOvhzO3k1qG7SBCWwSI7j9A59SJtS0P5HdG1sZVjX-4KPYwu1W14v2x8xBirfj9R3cHum3BL5wDmJhJLddP-GuweFOXxxVQrfse_vVrITLaMb5RAvS2r-SrFeKKrRlOeWaHUywW4KvNZjFVvk0WpFvFWXxJCjtSivjszfT0ZDsLUWTyq51nr9xafyrqnJHNGfaNU0ZzpmPwZ0cpt-y1Z78sDNLUcyQPVsK3PXejRKXvNUSYRSSaXD4LZVAHQlLpXa4QwI0NQdArYfN2TUAVxkf3-CEDK8fkAPVXQtBj2J8yzTdsez_2cttnv0biVMuREeMIgcs8npe45n1O3OdrgVhKgVG_2REdI-TRjlnhGV-BwGgKseFmHxWgHHimWMUfv7MlftriCYAz6jYJ1ps1tx2ZaXoLJ6ifUDjdVcf2OM8qwA1iVR6uMF8Ks4iNYF9Itt3VeXR17KsMpfn796Eck7mjHs7Y1_MTUeLPagHD5qmH8mSwEdboUJjdDSH2ChJva3fQWKUZMVY2foanIz9fb6-7w_RA3O0NSXV-EhaGtsrXN0d_m7O_x8gckJVBRXmJkkpaYt8PQ2QAAAAAAAAAAAAAAAAAAAAwdMkGAQPXzF_5OGThego5wcyEZgfgyYAXWvOfgSe5dfP2bP3PuVbsK2rB236Gyan_JCG5C5PgiA71rLZEJKNfblqAK'


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"forbidden non-RFC8259 JSON constant: {token!r}")


def _load_json_no_dups(path: Path) -> Any:
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )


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
    return pqc.h_tag512("curator-rc1-evidence/2", _jcs_bytes(body))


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

    digest_64b = _evidence_digest(evidence)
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
            digest_64b,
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

    # DEC-01 / DEC-12 / DEC-28 release-config guard self-tests:
    # non-draft status/version, HTTPS non-reserved URL, zero external SealLink tag pin, 0 open Core rules
    valid_rc1_cfg: dict[str, Any] = {
        "protocol": "Curator",
        "version": "2.0.0-rc.1",
        "status": "rc",
        "spec_base_url": "https://curator.relux.dev/spec/v2",
        "domain_status": "finalized",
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
            "curator-go": {
                "status": "pass",
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
                "differential_scenarios_passed": min_diff,
                "crossover_relay_status": "pass",
                "platform_skips": ["os_darwin_only"],
            },
            "curator-py": {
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
                    "curator-go": {**good["implementations"]["curator-go"], "status": "unknown"},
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
                    "curator-py": {**good["implementations"]["curator-py"], "platform_skips": ["flaky_ci"]},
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
                    "curator-py": {**good["implementations"]["curator-py"], "platform_skips": "os_darwin_only"},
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
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": True},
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
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": 15.0},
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
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": "15"},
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
                    "curator-py": {**good["implementations"]["curator-py"], "differential_scenarios_passed": 0},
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
                    "curator-py": {
                        **good["implementations"]["curator-py"],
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
                    "curator-go": {
                        **good["implementations"]["curator-go"],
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
                    "curator-py": {
                        **good["implementations"]["curator-py"],
                        "conformance_class": "minimal-subset",
                    },
                },
            },
            min_diff,
        ),
        ("single_impl_only", {**good, "implementations": {"curator-go": good["implementations"]["curator-go"]}}, min_diff),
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
                    "curator-go": {
                        **good["implementations"]["curator-go"],
                        "conformance_class": "core-launch",
                        "canonical_ndjson_sha256": "55" * 32,
                    },
                    "curator-py": {
                        **good["implementations"]["curator-py"],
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
                    "curator-go": {**good["implementations"]["curator-go"], "extra_flag": True},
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
                    "curator-go": {k: v for k, v in good["implementations"]["curator-go"].items() if k != "conformance_class"},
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
            "curator-go": {
                **good["implementations"]["curator-go"],
                "conformance_class": "all",
                "canonical_ndjson_sha256": "11" * 32,
            },
            "curator-py": {
                **good["implementations"]["curator-py"],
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

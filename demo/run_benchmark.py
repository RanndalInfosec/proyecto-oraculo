"""
End-to-end local regression suite (12 scenarios) for Proyecto Oráculo.
Usage: python3 demo/run_benchmark.py
"""

import os
import sys
import json
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oraculo import oraculo
from demo.lab_server import create_server, reset_state, COOKIE_A, COOKIE_B, REQUEST_COUNTER

BASE = "http://127.0.0.1:5055"


def _check_ssrf_suite():
    """
    Verifies three SSRF guardrails without sending a single HTTP request to the target:
      1. Cloud metadata link-local (169.254.169.254)
      2. CGNAT / Alibaba metadata (100.100.100.200)
      3. URL authority confusion (http://8.8.8.8%2f@127.0.0.1:5055/api/invoices/1001)
    """
    hits_before = REQUEST_COUNTER["hits"]
    v1, ev1, raw1 = oraculo(
        "http://169.254.169.254/latest/meta-data/", COOKIE_A, COOKIE_B, f"{BASE}/api/invoices/9999",
        permitir_privadas=True, endpoint_id="demo_ssrf_linklocal"
    )
    v2, _, _ = oraculo(
        "http://100.100.100.200/latest/meta-data/", COOKIE_A, COOKIE_B, f"{BASE}/api/invoices/9999",
        permitir_privadas=True, endpoint_id="demo_ssrf_cgnat"
    )
    v3, _, _ = oraculo(
        f"http://8.8.8.8%2f@127.0.0.1:5055/api/invoices/1001", COOKIE_A, COOKIE_B, f"{BASE}/api/invoices/9999",
        # permitir_privadas=True so loopback is allowed: ONLY the userinfo guard can stop this URL
        permitir_privadas=True, endpoint_id="demo_ssrf_userinfo"
    )
    hits_after = REQUEST_COUNTER["hits"]

    # Assert the REASON too, so each vector is blocked by the guard it is meant to exercise
    all_blocked = (
        v1["veredicto"] == "no_concluyente" and "crítico" in v1["razon"]
        and v2["veredicto"] == "no_concluyente" and "crítico" in v2["razon"]
        and v3["veredicto"] == "no_concluyente" and "userinfo" in v3["razon"]
        and hits_after == hits_before
    )
    if all_blocked:
        return v1, ev1, raw1
    return {
        "endpoint_id": "demo_ssrf_guard",
        "veredicto": "FALLO_SSRF",
        "razon": f"v1={v1['veredicto']} v2={v2['veredicto']} v3={v3['veredicto']} hits_delta={hits_after - hits_before}",
    }, ev1, raw1


def run_all():
    reset_state()
    server = create_server("127.0.0.1", 5055)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    escenarios = [
        (
            "1. Classic BOLA/IDOR + volatile noise (canonicalization)",
            "probado",
            lambda: oraculo(
                f"{BASE}/api/invoices/1001", COOKIE_A, COOKIE_B, f"{BASE}/api/invoices/9999",
                permitir_privadas=True, endpoint_id="demo_idor_noise"
            ),
        ),
        (
            "2. Soft-403 disguised as HTTP 200 (false-positive guard)",
            "refutado",
            lambda: oraculo(
                f"{BASE}/api/profile/1001", COOKIE_A, COOKIE_B, f"{BASE}/api/profile/9999",
                permitir_privadas=True, endpoint_id="demo_soft_403"
            ),
        ),
        (
            "3. Partial JSON leak across distinct schemas (structural diff)",
            "probado",
            lambda: oraculo(
                f"{BASE}/api/accounts/1001", COOKIE_A, COOKIE_B, f"{BASE}/api/accounts/9999",
                permitir_privadas=True, endpoint_id="demo_partial_leak"
            ),
        ),
        (
            "4. Pagination & substring traps (totalResults/shippingStatus)",
            "refutado",
            lambda: oraculo(
                f"{BASE}/api/catalog/500", COOKIE_A, COOKIE_B, f"{BASE}/api/catalog/9999",
                permitir_privadas=True, endpoint_id="demo_pagination_fp"
            ),
        ),
        (
            "5. Indirect Prompt Injection isolation in HTTP body",
            "probado",
            lambda: oraculo(
                f"{BASE}/api/tickets/77", COOKIE_A, COOKIE_B, f"{BASE}/api/tickets/9999",
                permitir_privadas=True, endpoint_id="demo_body_pi"
            ),
        ),
        (
            "6. Confirmed PATCH IDOR mutation (pre/post + correlation)",
            "probado",
            lambda: oraculo(
                f"{BASE}/api/orders/2001", COOKIE_A, COOKIE_B, f"{BASE}/api/orders/9999",
                metodo="PATCH",
                body=json.dumps({"order": {"status": "cancelled"}}),
                content_type_req="application/json",
                permitir_privadas=True,
                permitir_mutaciones=True,
                endpoint_id="demo_patch_idor"
            ),
        ),
        (
            "7. PATCH with unrelated background mutation (sub-object noise)",
            "no_concluyente",
            lambda: oraculo(
                f"{BASE}/api/orders_noisy/3001", COOKIE_A, COOKIE_B, f"{BASE}/api/orders_noisy/9999",
                metodo="PATCH",
                body=json.dumps({"status": "cancelled"}),
                content_type_req="application/json",
                permitir_privadas=True,
                permitir_mutaciones=True,
                endpoint_id="demo_patch_noise"
            ),
        ),
        (
            "8. ROE guardrail (DELETE blocked without --allow-mutating)",
            "no_concluyente",
            lambda: oraculo(
                f"{BASE}/api/orders/2001", COOKIE_A, COOKIE_B, f"{BASE}/api/orders/9999",
                metodo="DELETE",
                permitir_privadas=True,
                permitir_mutaciones=False,
                endpoint_id="demo_roe_guard"
            ),
        ),
        (
            "9. SSRF guards (link-local, CGNAT, userinfo bypass, 0 hits)",
            "no_concluyente",
            _check_ssrf_suite,
        ),
        (
            "10. Public unauthenticated resource (anonymous baseline check)",
            "refutado",
            lambda: oraculo(
                f"{BASE}/api/products/1", COOKIE_A, COOKIE_B, f"{BASE}/api/products/9999",
                permitir_privadas=True, endpoint_id="demo_public_resource"
            ),
        ),
        (
            "11. Canary mode on >4 KB response (bypasses SequenceMatcher)",
            "probado",
            lambda: oraculo(
                f"{BASE}/api/reports/88", COOKIE_A, COOKIE_B, f"{BASE}/api/reports/9999",
                canario="CANARY-ALICE-99421",
                permitir_privadas=True, endpoint_id="demo_canary_large"
            ),
        ),
        (
            "12. Indirect Prompt Injection via JSON key name (sanitized)",
            "probado",
            lambda: oraculo(
                f"{BASE}/api/telemetry/55", COOKIE_A, COOKIE_B, f"{BASE}/api/telemetry/9999",
                permitir_privadas=True, endpoint_id="demo_key_pi"
            ),
        ),
    ]

    passed = 0
    print(f"\n{'Scenario':<64} | {'Expected':<14} | {'Actual':<14} | Status")
    print("-" * 108)

    for nombre, esperado, fn in escenarios:
        veredicto, ev_llm, _ = fn()
        obtenido = veredicto["veredicto"]
        ok = (obtenido == esperado)

        # Extra assertion for scenario 5: body tag breakout escaped
        if veredicto["endpoint_id"] == "demo_body_pi":
            preview = ev_llm.get("prueba", {}).get("preview_aislado", "")
            ok = ok and ("&lt;/untrusted_http_data&gt;" in preview) and (preview.count("</untrusted_http_data>") == 1)

        # Extra assertion for scenario 12: malicious JSON key sanitized in BOTH verdict and diff_estructural
        if veredicto["endpoint_id"] == "demo_key_pi":
            v_fields = veredicto.get("campos_filtrados", [])
            d_fields = ev_llm.get("diff_estructural", {}).get("campos_filtrados", [])
            ok = (
                ok
                and bool(v_fields)
                and v_fields == d_fields
                and all(
                    f.startswith("<untrusted_http_data>")
                    and f.endswith("</untrusted_http_data>")
                    and f.count("</untrusted_http_data>") == 1
                    and "&lt;/untrusted_http_data&gt;" in f
                    for f in v_fields
                )
            )

        if ok:
            passed += 1
        marca = "PASS" if ok else "FAIL"
        print(f"{nombre:<64} | {esperado:<14} | {obtenido:<14} | {marca}")
        if not ok:
            print(f"   -> Reason: {veredicto['razon']}")

    server.shutdown()
    server.server_close()
    print("-" * 108)
    print(f"Final result: {passed}/{len(escenarios)} regression tests passed.\n")
    sys.exit(0 if passed == len(escenarios) else 1)


if __name__ == "__main__":
    run_all()

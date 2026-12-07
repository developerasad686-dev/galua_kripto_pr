import json
from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from .galois_core import GaloisFieldEngine, GaloisMathError
from .models import CalculationHistory


def index(request):
    history = CalculationHistory.objects.all()[:15]
    return render(request, 'field_lab/index.html', {'history': history})


@csrf_exempt
def api_calculate(request):
    if request.method != 'POST':
        return JsonResponse({'error': "Faqat POST so'rovi qabul qilinadi."}, status=405)
    try:
        data = json.loads(request.body)
        p = int(data.get('p', 2))
        n = int(data.get('n', 1))
        mod_poly = data.get('mod_poly', '').strip()
        op = data.get('operation', 'add')
        a_str = data.get('a', '0')
        b_str = data.get('b', '0')

        engine = GaloisFieldEngine(p=p, n=n, mod_poly_str=mod_poly)
        output = engine.operate(a_str, b_str, op)

        CalculationHistory.objects.create(
            field_spec=f"GF({p}^{n})" if n > 1 else f"GF({p})",
            mod_poly=mod_poly if n > 1 else '-',
            operand_a=a_str,
            operand_b=b_str if op not in ('inv',) else '-',
            operation=op.upper(),
            result_poly=output['result']['poly'],
            result_int=output['result']['int']
        )
        return JsonResponse({'status': 'ok', 'data': output})
    except (GaloisMathError, ValueError, ZeroDivisionError) as e:
        return JsonResponse({'status': 'error', 'message': str(e)}, status=400)


@csrf_exempt
def api_analyze_field(request):
    if request.method != 'POST':
        return JsonResponse({'error': "Faqat POST so'rovi qabul qilinadi."}, status=405)
    try:
        data = json.loads(request.body)
        p = int(data.get('p', 2))
        n = int(data.get('n', 3))
        mod_poly = data.get('mod_poly', '').strip()
        action = data.get('action', 'polys')

        engine = GaloisFieldEngine(p=p, n=n, mod_poly_str=mod_poly)

        if action == 'polys':
            polys = engine.find_irreducible_polys(limit=20)
            return JsonResponse({'status': 'ok', 'polys': polys})

        elif action == 'cayley':
            tables = engine.generate_cayley_tables()
            return JsonResponse({'status': 'ok', 'tables': tables})

        elif action == 'visual':
            gen_str = data.get('generator', 'x' if n > 1 else '2')
            vis = engine.generate_visual_data(generator_str=gen_str)
            return JsonResponse({'status': 'ok', 'visual': vis})

        elif action == 'sbox':
            sbox_data = engine.generate_aes_sbox()
            return JsonResponse({'status': 'ok', 'sbox': sbox_data})

        elif action == 'mixcolumns':
            state_bytes = data.get('state', [])
            inverse = bool(data.get('inverse', False))
            mc_data = engine.aes_mix_columns(state_bytes, inverse=inverse)
            return JsonResponse({'status': 'ok', 'mixcolumns': mc_data})

        elif action == 'aes128':
            pt = data.get('plaintext', [])
            key = data.get('key', [])
            trace = engine.aes_128_encrypt_trace(pt, key)
            return JsonResponse({'status': 'ok', 'aes128': trace})

        elif action == 'aes128_decrypt':
            ct = data.get('ciphertext', [])
            key = data.get('key', [])
            trace = engine.aes_128_decrypt_trace(ct, key)
            return JsonResponse({'status': 'ok', 'aes128_decrypt': trace})

        elif action == 'aes_mode':
            res_data = engine.aes_128_cipher_mode(
                action=data.get('mode_action', 'encrypt'),
                mode=data.get('cipher_mode', 'CBC'),
                input_format=data.get('input_format', 'text'),
                payload_str=data.get('payload', ''),
                key_format=data.get('key_format', 'text'),
                key_str=data.get('key', ''),
                iv_hex=data.get('iv_hex', '')
            )
            return JsonResponse({'status': 'ok', 'aes_mode': res_data})

        elif action == 'reed_solomon':
            raw_pos = data.get('corrupt_positions', [])
            positions = [int(p_idx) for p_idx in raw_pos if str(p_idx).strip() != '']
            err_vals = [v.strip() for v in data.get('corrupt_values', []) if v.strip() != '']
            rs_res = engine.rs_encode_and_correct(
                message_str=data.get('message', ''),
                input_format=data.get('input_format', 'text'),
                nsym=int(data.get('nsym', 6)),
                corrupt_positions=positions,
                corrupt_values_hex=err_vals
            )
            return JsonResponse({'status': 'ok', 'reed_solomon': rs_res})

        elif action == 'ecc':
            px_raw = str(data.get('px', '')).strip()
            py_raw = str(data.get('py', '')).strip()
            qx_raw = str(data.get('qx', '')).strip()
            qy_raw = str(data.get('qy', '')).strip()
            ecc_res = engine.ecc_analyze_and_operate(
                a=int(data.get('ecc_a', 2)),
                b=int(data.get('ecc_b', 2)),
                action_type=data.get('ecc_action', 'scalar'),
                px=int(px_raw) if px_raw != '' else None,
                py=int(py_raw) if py_raw != '' else None,
                qx=int(qx_raw) if qx_raw != '' else None,
                qy=int(qy_raw) if qy_raw != '' else None,
                scalar_k=int(data.get('scalar_k', 4))
            )
            return JsonResponse({'status': 'ok', 'ecc': ecc_res})

        elif action == 'ecdh':
            ecdh_res = engine.ecdh_key_exchange(
                a=int(data.get('ecc_a', 2)),
                b=int(data.get('ecc_b', 3)),
                gx=int(data.get('gx', 3)),
                gy=int(data.get('gy', 6)),
                priv_alice=int(data.get('priv_alice', 14)),
                priv_bob=int(data.get('priv_bob', 23))
            )
            return JsonResponse({'status': 'ok', 'ecdh': ecdh_res})

        else:
            return JsonResponse({'status': 'error', 'message': "Noma'lum action."}, status=400)

    except (GaloisMathError, ValueError, ZeroDivisionError) as e:
        return JsonResponse({'status': 'error', 'message': str(e)}, status=400)

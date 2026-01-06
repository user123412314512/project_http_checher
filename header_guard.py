# header_guard.py
import requests
import sys

# --- 1. Конфигурация и веса штрафов ---
MAX_SCORE = 100
PENALTIES = {
    'CSP_MISSING': 30,
    'HSTS_MISSING': 25,
    'NOSNIFF_MISSING': 15,
    'XFO_MISSING': 10,
    'HSTS_SHORT_MAX_AGE': 10,
    'CSP_WEAK_DIRECTIVE': 15,
    'INFO_LEAK_SERVER': 5,
}

# --- 2. Движок Рекомендаций (База знаний) ---
RECOMMENDATIONS = {
    'CSP_MISSING': {
        'risk': 'КРИТИЧЕСКИЙ',
        'desc': 'Отсутствует Content-Security-Policy. Сайт уязвим для XSS-атак.',
        'fix_nginx': "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' https://trusted-cdn.com; object-src 'none'; base-uri 'self';\";"
    },
    'HSTS_MISSING': {
        'risk': 'ВЫСОКИЙ',
        'desc': 'Отсутствует Strict-Transport-Security. Уязвимость к SSL-Stripping.',
        'fix_nginx': "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\";"
    },
    'HSTS_SHORT_MAX_AGE': {
        'risk': 'СРЕДНИЙ',
        'desc': 'HSTS max-age установлен менее чем на 1 год. Срок жизни защиты слишком мал.',
        'fix_nginx': 'Увеличьте значение max-age: "max-age=31536000;" (1 год).'
    },
    # ... другие рекомендации ...
    'XFO_MISSING': {
        'risk': 'СРЕДНИЙ',
        'desc': 'Отсутствует X-Frame-Options. Сайт уязвим для Clickjacking.',
        'fix_nginx': 'add_header X-Frame-Options "SAMEORIGIN";'
    },
    'INFO_LEAK_SERVER': {
        'risk': 'НИЗКИЙ',
        'desc': 'Заголовок Server раскрывает версию ПО. Рекомендуется маскировка.',
        'fix_nginx': 'В конфигурации Nginx используйте: server_tokens off;'
    }
}


def get_risk_category(score):
    """Определяет категорию риска на основе итогового балла."""
    if score >= 90: return "A+ (ИДЕАЛЬНО)"
    if score >= 80: return "A (ОТЛИЧНО)"
    if score >= 60: return "B (ХОРОШО, НУЖНА ОПТИМИЗАЦИЯ)"
    if score >= 40: return "C (УДОВЛЕТВОРИТЕЛЬНО)"
    return "F (КРИТИЧЕСКИ ОПАСНО)"


def fetch_headers(url):
    """Выполняет HTTP-запрос и возвращает заголовки."""
    print(f"[*] Анализирую: {url}")
    try:
        # Используем безопасный метод (проверяем SSL) и не отключаем редиректы (важно для HSTS)
        response = requests.get(url, allow_redirects=True, timeout=10)
        return response.headers, response.status_code
    except requests.exceptions.RequestException as e:
        print(f"[!] Ошибка соединения: {e}")
        return None, None


def analyze_security_headers(headers):
    """Проверяет заголовки, рассчитывает score и составляет список проблем."""
    current_score = MAX_SCORE
    issues = []

    # Делаем ключи нечувствительными к регистру
    h = {k.lower(): v for k, v in headers.items()}

    # --- КРИТИЧЕСКАЯ ПРОВЕРКА (СИЛЬНЫЕ ШТРАФЫ) ---

    # 1. Content-Security-Policy (CSP)
    if 'content-security-policy' not in h:
        current_score -= PENALTIES['CSP_MISSING']
        issues.append('CSP_MISSING')
    elif "unsafe-inline" in h.get('content-security-policy', '').lower() or "'none'" not in h.get('object-src',
                                                                                                  '').lower():
        current_score -= PENALTIES['CSP_WEAK_DIRECTIVE']
        issues.append('CSP_WEAK_DIRECTIVE')

    # 2. Strict-Transport-Security (HSTS)
    if 'strict-transport-security' not in h:
        current_score -= PENALTIES['HSTS_MISSING']
        issues.append('HSTS_MISSING')
    else:
        # Проверка на минимальный срок (1 год = 31536000 сек)
        hsts_value = h['strict-transport-security']
        if 'max-age' in hsts_value:
            try:
                max_age = int(hsts_value.split('max-age=')[1].split(';')[0].strip())
                if max_age < 31536000:
                    current_score -= PENALTIES['HSTS_SHORT_MAX_AGE']
                    issues.append('HSTS_SHORT_MAX_AGE')
            except:
                pass  # Проблема парсинга не должна обвалить скрипт

    # 3. X-Content-Type-Options (Nosniff)
    if h.get('x-content-type-options') != 'nosniff':
        current_score -= PENALTIES['NOSNIFF_MISSING']
        issues.append('NOSNIFF_MISSING')

    # 4. X-Frame-Options / frame-ancestors
    if 'x-frame-options' not in h and 'frame-ancestors' not in h.get('content-security-policy', '').lower():
        current_score -= PENALTIES['XFO_MISSING']
        issues.append('XFO_MISSING')

    # --- ПРОВЕРКА РАСКРЫТИЯ ИНФОРМАЦИИ (НИЗКИЕ ШТРАФЫ) ---

    # 5. Server Header
    if 'server' in h:
        current_score -= PENALTIES['INFO_LEAK_SERVER']
        issues.append('INFO_LEAK_SERVER')

    # 6. Referrer-Policy
    if 'referrer-policy' not in h or 'no-referrer' in h.get('referrer-policy', '').lower():
        # Штраф за отсутствие/слабость Referrer-Policy
        # В этом примере не штрафуем, а только рекомендуем
        pass

        # Корректировка Score (чтобы не ушел в минус)
    final_score = max(0, current_score)
    return final_score, list(set(issues))  # set для уникальности проблем


def generate_report(url, score, headers, issues):
    """Генерирует финальный отчет в консоль."""
    category = get_risk_category(score)

    print("\n" + "=" * 70)
    print(f"| АУДИТ БЕЗОПАСНОСТИ HTTP-ЗАГОЛОВКОВ | HeaderGuard v1.0 |")
    print("=" * 70)
    print(f"| Целевой URL: {url}")
    print(f"| Итоговый балл: {score}/{MAX_SCORE}")
    print(f"| Категория риска: {category}")
    print("=" * 70)

    if issues:
        print("\n[!] ОБНАРУЖЕННЫЕ ПРОБЛЕМЫ И РЕКОМЕНДАЦИИ (Action Items):")
        for issue_key in issues:
            rec = RECOMMENDATIONS.get(issue_key)
            if rec:
                print(f"\n--- ПРОБЛЕМА: {rec['desc']} ({rec['risk']}) ---")
                print(f"   [!] Угроза: {rec['desc']}")
                print(f"   [+] РЕШЕНИЕ (Nginx): {rec['fix_nginx']}")
            else:
                print(f"   [!] Обнаружена проблема {issue_key}, но рекомендации нет.")
    else:
        print("\n[+] ПОЗДРАВЛЯЮ! Критических проблем с заголовками не найдено.")

    print("\n[--- Сырые заголовки ответа ---]")
    for key, value in headers.items():
        print(f"   {key}: {value}")
    print("=" * 70 + "\n")


def main():
    if len(sys.argv) != 2:
        print(f"Использование: python {sys.argv[0]} <URL>")
        print("Пример: python header_guard.py https://example.com")
        sys.exit(1)

    target_url = sys.argv[1]

    # Обеспечиваем корректный протокол для запроса
    if not target_url.startswith('http'):
        target_url = 'https://' + target_url

    headers, status = fetch_headers(target_url)

    if headers:
        score, issues = analyze_security_headers(headers)
        generate_report(target_url, score, headers, issues)


if __name__ == "__main__":
    main()
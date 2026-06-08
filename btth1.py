raw_logs = []
processed_logs = []


def clean_logs(log_string):
    """
    Làm sạch dữ liệu log:
    - Xóa ! @ # $
    - Tách thành list bằng dấu ;
    """
    table = str.maketrans('', '', '!@#$')
    cleaned_text = log_string.translate(table)

    logs = [log.strip() for log in cleaned_text.split(';') if log.strip()]

    return logs


def filter_danger_logs():
    """
    Lọc log chứa ERROR hoặc CRITICAL
    """
    global raw_logs

    danger_logs = [
        log for log in raw_logs
        if "ERROR" in log.upper() or "CRITICAL" in log.upper()
    ]

    return danger_logs


def mask_ip_logs(logs):
    """
    Mã hóa IP:
    192.168.1.1 -> 192.168.*.*
    """
    masked_logs = []

    for log in logs:
        words = log.split()

        for i in range(len(words)):
            if '.' in words[i]:
                parts = words[i].split('.')

                if len(parts) == 4:
                    words[i] = '.'.join(parts[:2] + ['*', '*'])

        masked_logs.append(' '.join(words))

    return masked_logs


while True:
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")

    choice = input("Chọn chức năng (1-4): ")

    match choice:

        case '1':
            print("\n--- NẠP DỮ LIỆU LOG ---")

            log_input = input(
                "Nhập chuỗi log thô (cách nhau bởi dấu ;): "
            )

            raw_logs = clean_logs(log_input)

            print(
                f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống."
            )

        case '2':
            print("\n--- LỌC CẢNH BÁO ---")

            if len(raw_logs) == 0:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
                continue

            processed_logs = filter_danger_logs()

            print(
                f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:"
            )

            for log in processed_logs:
                print(f"- {log}")

        case '3':
            print("\n--- MÃ HÓA IP ---")

            if len(raw_logs) == 0:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
                continue

            safe_logs = mask_ip_logs(processed_logs)

            print("Báo cáo log an toàn:")

            for i, log in enumerate(safe_logs, start=1):
                print(f"{i}. {log}")

        case '4':
            print("Đóng hệ thống thành công!")
            break

        case _:
            print("Lựa chọn không hợp lệ!")
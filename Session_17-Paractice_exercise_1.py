raw_logs = []
processed_logs = []


def clean_log_input(raw_input):
    """
   Clean up the raw log string entered by the user.

    Procedure:

    - Use str.maketrans() and str.translate() to remove unwanted characters (!@#$).

    - Use split(';') to split into a list of separate log lines.

    - Use strip() to remove extra whitespace from each element.

    Parameters:

    raw_input(str): The raw log string entered by the user, separated by semicolons.

    Return:

    list[str]: A list of cleaned log lines.
    """
    # Loại bỏ ký tự rác bằng translate/maketrans
    junk_chars = "!@#$"
    remove_table = str.maketrans("", "", junk_chars)
    cleaned_input = raw_input.translate(remove_table)

    # Tách theo dấu chấm phẩy và strip khoảng trắng từng phần tử
    log_list = [line.strip() for line in cleaned_input.split(";") if line.strip()]
    return log_list


def filter_high_severity(logs):
    """
    Filter logs with a high risk level (ERROR or CRITICAL).

    Required technique: Use List Comprehension to iterate and filter.

    Parameters:

    logs(list[str]): List of cleaned logs (raw_logs).

    Return:

    list[str] | None: List of logs containing the keyword ERROR/CRITICAL,

    or None if the input data is empty.
    """
    if not logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return None

    # List Comprehension: lọc dòng chứa ERROR hoặc CRITICAL (không phân biệt hoa thường)
    high_severity = [
        line for line in logs
        if "error" in line.lower() or "critical" in line.lower()
    ]
    return high_severity


def mask_ip_address(log_line):
    """
    Che giấu 2 octet cuối của địa chỉ IP trong một dòng log.

    Quy trình:
      - split() tách dòng log thành từng từ.
      - Với mỗi từ, kiểm tra định dạng IP (chứa đúng 3 dấu chấm, các phần là số).
      - Dùng split('.') + join() để ghép lại phần đầu với '*.* ở cuối.
      - Nếu không có IP, giữ nguyên từ đó.

    Tham số:
        log_line (str): Một dòng log cần xử lý.

    Trả về:
        str: Dòng log đã được che giấu địa chỉ IP.
    """
    words = log_line.split()
    masked_words = []

    for word in words:
        parts = word.split(".")
        # Kiểm tra định dạng IP: đúng 4 phần, mỗi phần là chữ số
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            # Giữ 2 octet đầu, che 2 octet cuối
            masked_ip = ".".join(parts[:2]) + ".*.*"
            masked_words.append(masked_ip)
        else:
            masked_words.append(word)

    return " ".join(masked_words)


def process_ip_masking(logs):
    """
    Iterate through the list of dangerous logs and mask all IP addresses.

    Call the mask_ip_address() function for each line, and print the results.

    Parameters:

    logs(list[str]): List of filtered logs (processed_logs).

    Return:

    list[str] | None: List of IP-encoded logs,

    or None if the input data is empty.
    """
    if not logs:
        print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
        return None

    masked_logs = [mask_ip_address(line) for line in logs]
    return masked_logs


def main():
    """
    The main function coordinates the program's command-line interface.

    It manages menu loops and calls corresponding business functions.

    It uses the global variables raw_logs and processed_logs to share data between functions.
    """
    global raw_logs, processed_logs

    while True:
        print("\n============= SECURITY LOG ANALYZER =============")
        print("1. Nhập và làm sạch dữ liệu Log thô")
        print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
        print("3. Mã hóa địa chỉ IP (Masking)")
        print("4. Đóng hệ thống")
        print("=================================================")

        choice = input("Chọn chức năng (1-4): ").strip()

        match choice:
            case "1":
                print("--- NẠP DỮ LIỆU LOG ---")
                raw_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")
                raw_logs = clean_log_input(raw_input)
                processed_logs = []  # Reset processed khi nạp dữ liệu mới
                print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")

            case "2":
                print("--- LỌC CẢNH BÁO ---")
                result = filter_high_severity(raw_logs)
                if result is not None:
                    processed_logs = result
                    if processed_logs:
                        print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
                        for line in processed_logs:
                            print(f"  - {line}")
                    else:
                        print("Không tìm thấy cảnh báo ERROR/CRITICAL nào trong dữ liệu.")

            case "3":
                print("--- MÃ HÓA IP ---")
                if not raw_logs:
                    print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
                elif not processed_logs:
                    print("Chưa có log cảnh báo, vui lòng thực hiện chức năng 2 trước.")
                else:
                    masked = process_ip_masking(processed_logs)
                    if masked:
                        print("Báo cáo log an toàn:")
                        for idx, line in enumerate(masked, start=1):
                            print(f"  {idx}. {line}")

            case "4":
                print("Hệ thống đã đóng. Tạm biệt!")
                break

            case _:
                print("Lựa chọn không hợp lệ. Vui lòng nhập số từ 1 đến 4.")


if __name__ == "__main__":
    main()
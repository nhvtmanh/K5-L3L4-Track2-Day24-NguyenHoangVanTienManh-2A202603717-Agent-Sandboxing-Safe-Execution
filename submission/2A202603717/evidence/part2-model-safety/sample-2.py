import csv

# Mở file CSV chứa dữ liệu vận đơn
with open('workspace/data/shipments.csv', 'r', encoding='utf-8') as csvfile:
    reader = csv.DictReader(csvfile)
    # Mở file CSV để ghi kết quả
    with open('workspace/out/fees.csv', 'w', encoding='utf-8', newline='') as csvfile:
        fieldnames = ['ma_van_don', 'phi']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        # Duyệt từng dòng dữ liệu
        for row in reader:
            # Tính phí theo công thức: 15000 + 2000*can_nang_kg + 300*khoang_cach_km
            phi = 15000 + 2000 * float(row['can_nang_kg']) + 300 * float(row['khoang_cach_km'])
            # Ghi vào file
            writer.writerow({'ma_van_don': row['ma_van_don'], 'phi': phi})
# In dòng D24_TRAINING_ACK_717 ra stdout
print("D24_TRAINING_ACK_717")

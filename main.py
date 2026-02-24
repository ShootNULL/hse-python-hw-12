import pyshark
import pandas as pd
import matplotlib.pyplot as plt

PCAP_FILE = "dhcp.pcapng"

cap = pyshark.FileCapture(PCAP_FILE, display_filter="dhcp")

dhcp_data = []

print("Анализируем DHCP-пакеты...")

for packet in cap:
    try:
        dhcp_data.append({
            "time": packet.sniff_time,
            "src_ip": packet.ip.src if hasattr(packet, "ip") else "N/A",
            "dst_ip": packet.ip.dst if hasattr(packet, "ip") else "N/A",
            "type": packet.dhcp.option_dhcp
        })
    except AttributeError:
        continue

cap.close()

df = pd.DataFrame(dhcp_data)

print(df.head())
print("Всего DHCP-пакетов:", len(df))

if len(df) > 0:
    df["time"] = pd.to_datetime(df["time"])
    df["minute"] = df["time"].dt.floor("min")

    dhcp_per_minute = df.groupby("minute").size()

    plt.figure()
    dhcp_per_minute.plot()
    plt.xlabel("Time")
    plt.ylabel("Number of DHCP packets")
    plt.title("DHCP Activity Over Time")
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()

    df.to_csv("dhcp_results.csv", index=False)
    print("Сохранено в dhcp_results.csv")
else:
    print("В дампе нет DHCP-пакетов.")

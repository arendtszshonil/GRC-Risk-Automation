import requests
import pandas as pd
import time
import matplotlib.pyplot as plt
import seaborn as sns

# 1. Define the Hybrid Asset Inventory (Digital & Physical)
data = [
    # Digital Assets (Will query the NVD API for real scores)
    {"asset_name": "AutoCAD Engineer Workstation", "criticality": 5, "cve_id": "CVE-2022-30190"}, # Follina Windows RCE
    {"asset_name": "Client Project Briefing Portal", "criticality": 5, "cve_id": "CVE-2023-23397"}, # Outlook Vulnerability
    {"asset_name": "Network Printer & Plotter", "criticality": 2, "cve_id": "CVE-2021-34527"}, # PrintNightmare
    
    # Physical Assets (No CVE, requires a manual baseline severity score for physical theft/loss)
    {"asset_name": "Physical Printed CAD Drawings", "criticality": 4, "cve_id": "Physical Risk", "manual_severity": 7.0}
]

def get_severity_score(item):
    """Fetches the CVSS score from the API, or uses a manual score for physical assets."""
    cve_id = item.get('cve_id')
    
    # If it's a physical risk, return the manual score immediately
    if cve_id == "Physical Risk":
        print(f"Processing physical risk for {item['asset_name']}...")
        return item.get('manual_severity', 0.0)

    # Otherwise, query the NIST NVD API
    print(f"Fetching API data for {cve_id}...")
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    
    try:
        response = requests.get(url)
        if response.status_code == 200:
            res_data = response.json()
            vulnerabilities = res_data.get('vulnerabilities', [])
            if vulnerabilities:
                metrics = vulnerabilities[0]['cve'].get('metrics', {})
                cvss_data = metrics.get('cvssMetricV31', metrics.get('cvssMetricV30', metrics.get('cvssMetricV2', [])))
                if cvss_data:
                    return cvss_data[0]['cvssData']['baseScore']
    except Exception as e:
        print(f"Error fetching {cve_id}: {e}")
    return 0.0

# 2. Process the Data and Calculate Risk
results = []
for item in data:
    severity = get_severity_score(item)
    # The Core GRC Logic: Risk = Criticality x Severity
    risk_score = round(item['criticality'] * severity, 2)
    
    results.append({
        "Business Asset": item['asset_name'],
        "Criticality": item['criticality'],
        "Vulnerability ID": item['cve_id'],
        "Severity Score": severity,
        "Total Risk Score": risk_score
    })
    
    # Only sleep if we actually pinged the API
    if item['cve_id'] != "Physical Risk":
        time.sleep(6)

# 3. Output as a Prioritized Table
df = pd.DataFrame(results)
df = df.sort_values(by="Total Risk Score", ascending=False)

print("\n--- UPDATED ASSET RISK REGISTER ---")
print(df)
df.to_csv("hybrid_risk_register.csv", index=False)

# 4. Generate the Heatmap Visualization
print("\nGenerating Risk Visualization...")
sns.set_theme(style="whitegrid")
plt.figure(figsize=(10, 6))

ax = sns.barplot(x="Total Risk Score", y="Business Asset", data=df, palette="mako")

plt.title("Engineering & Consulting Risk Prioritization", fontsize=16, fontweight='bold')
plt.xlabel("Total Risk Score (Criticality x Severity)", fontsize=12)
plt.ylabel("Asset", fontsize=12)

plt.tight_layout()
plt.savefig("engineering_risk_chart.png", dpi=300)
print("Visualization saved as 'engineering_risk_chart.png'")
plt.show()
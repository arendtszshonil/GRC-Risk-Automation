import requests
import pandas as pd
import time
import matplotlib.pyplot as plt
import seaborn as sns

# 1. Defining IQ's Mock Assets and Vulnerabilities
data = [
    {"asset_name": "IQ Retail Database", "criticality": 5, "cve_id": "CVE-2021-44228"}, # Log4j
    {"asset_name": "Consultant Laptop", "criticality": 3, "cve_id": "CVE-2023-23397"}, # Outlook Vulnerability
    {"asset_name": "Public Web Portal", "criticality": 4, "cve_id": "CVE-2024-21413"}, # MonikerLink
    {"asset_name": "Office Printer", "criticality": 1, "cve_id": "CVE-2022-24290"}  # Generic Print bug
]

def get_cvss_score(cve_id):
    """Fetches the CVSS score from the NVD API."""
    print(f"Fetching data for {cve_id}...")
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    
    try:
        response = requests.get(url)
        if response.status_code == 200:
            res_data = response.json()
            # Navigate the JSON structure to find the score
            vulnerabilities = res_data.get('vulnerabilities', [])
            if vulnerabilities:
                metrics = vulnerabilities[0]['cve'].get('metrics', {})
                # Try to get CVSS v3.1 score first, then v3.0, then v2.0
                cvss_data = metrics.get('cvssMetricV31', metrics.get('cvssMetricV30', metrics.get('cvssMetricV2', [])))
                return cvss_data[0]['cvssData']['baseScore']
    except Exception as e:
        print(f"Error fetching {cve_id}: {e}")
    return 0.0

# 2. Process the Data
results = []
for item in data:
    cvss = get_cvss_score(item['cve_id'])
    # The GRC Logic: Risk = Criticality * CVSS
    risk_score = round(item['criticality'] * cvss, 2)
    
    results.append({
        "Asset": item['asset_name'],
        "Criticality": item['criticality'],
        "CVE ID": item['cve_id'],
        "CVSS Base Score": cvss,
        "Total Risk Score": risk_score
    })
    time.sleep(6) # NVD API has rate limits for public users!

# 3. Output as a Prioritized Table
df = pd.DataFrame(results)
df = df.sort_values(by="Total Risk Score", ascending=False)

print("\n--- IQ PRIORITIZED RISK REGISTER ---")
print(df)

# Export to CSV for GitHub repo
df.to_csv("iq_risk_register.csv", index=False)
# 4. Generate Risk Visualization
print("Generating Risk Visualization...")

# Set the style and size of the chart
sns.set_theme(style="whitegrid")
plt.figure(figsize=(10, 6))

# Create a horizontal bar chart
# The 'flare' palette automatically colors higher risks darker
ax = sns.barplot(x="Total Risk Score", y="Asset", data=df, palette="flare")

# Add titles and labels
plt.title("IQ Asset Risk Prioritization", fontsize=16, fontweight='bold')
plt.xlabel("Total Risk Score (Asset Criticality x CVSS)", fontsize=12)
plt.ylabel("Business Asset", fontsize=12)

# Save the image to folder
plt.tight_layout()
plt.savefig("iq_risk_chart.png", dpi=300)
print("Visualization successfully saved as 'iq_risk_chart.png'")

# Show the chart 
plt.show()
import os

app_path = r"C:\Users\Mahdi\Desktop\Projet_Phishing\phishguard-dashboard\src\App.jsx"
dash_path = r"C:\Users\Mahdi\Desktop\Projet_Phishing\phishguard-dashboard\src\components\DashboardView.jsx"

with open(app_path, "r", encoding="utf-8") as f:
    app_content = f.read()
    
# Replace in App.jsx
app_content = app_content.replace(
    '                        <span className="text-slate-500 text-xs block mb-1">Latency</span>',
    '                        <span className="text-slate-500 text-xs block mb-1">Latency (Total)</span>'
)
app_content = app_content.replace(
    "{selectedLog.full_xai_payload?.latency_sec ? selectedLog.full_xai_payload.latency_sec.toFixed(3) + 's' : 'N/A'}",
    "{selectedLog.full_xai_payload?.total_latency_sec ? selectedLog.full_xai_payload.total_latency_sec.toFixed(3) + 's' : (selectedLog.full_xai_payload?.latency_sec ? selectedLog.full_xai_payload.latency_sec.toFixed(3) + 's' : 'N/A')}"
)

with open(app_path, "w", encoding="utf-8") as f:
    f.write(app_content)


with open(dash_path, "r", encoding="utf-8") as f:
    dash_content = f.read()
    
# Replace in DashboardView.jsx
dash_content = dash_content.replace(
    '{label:"Latency",value:isSt?"N/A":(reportData?.latency_sec!=null?reportData.latency_sec.toFixed(3)+"s":"N/A"),colour:"text-slate-300"}',
    '{label:"Total Latency",value:(reportData?.total_latency_sec!=null?reportData.total_latency_sec.toFixed(3)+"s":(reportData?.latency_sec!=null?reportData.latency_sec.toFixed(3)+"s":"N/A")),colour:"text-slate-300"}'
)

with open(dash_path, "w", encoding="utf-8") as f:
    f.write(dash_content)

print("Replaced!")

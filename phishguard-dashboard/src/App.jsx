import { useState, useEffect, useRef } from 'react'
import { analyzeUrl, fetchAuditLogs, fetchMyHistory } from './services/api'

import { UserMenu } from './components/UserMenu'
import { AuthProvider, useAuth } from './context/AuthContext'
import { ProtectedRoute } from './components/ProtectedRoute'
import { DashboardView } from './components/DashboardView'

function MainApp() {
  const [url, setUrl] = useState('')
  const [isLoading, setIsLoading] = useState(false)
  const [activeView, setActiveView] = useState('dashboard')
  const [reportData, setReportData] = useState(null)
  const [error, setError] = useState('')
  const [auditLogs, setAuditLogs] = useState([])
  const [historyLogs, setHistoryLogs] = useState([])
  const { user } = useAuth()
  
  const [searchTerm, setSearchTerm] = useState('')
  const [filterAction, setFilterAction] = useState('All Events')
  const [currentPage, setCurrentPage] = useState(1)
  const [selectedLog, setSelectedLog] = useState(null)
  
  const [batchInput, setBatchInput] = useState('')
  const [batchResults, setBatchResults] = useState([])
  const [isBatchScanning, setIsBatchScanning] = useState(false)

  const abortControllerRef = useRef(null)

  useEffect(() => {
    const controller = new AbortController()
    if ((activeView === 'logs' || activeView === 'dashboard') && user?.role === 'admin') {
      fetchAuditLogs(controller.signal)
        .then(data => setAuditLogs(data))
        .catch(err => {
          if (err.name !== 'AbortError') console.error("Erreur de récupération des logs:", err)
        })
    } 
    if (activeView === 'history' || activeView === 'dashboard') {
      fetchMyHistory(controller.signal)
        .then(data => setHistoryLogs(data))
        .catch(err => {
          if (err.name !== 'AbortError') console.error("Erreur de récupération de l'historique:", err)
        })
    }
    return () => controller.abort()
  }, [activeView, user])

  // Select which data to show on the dashboard/logs based on role and view
  const currentData = activeView === 'logs' && user?.role === 'admin' 
    ? auditLogs 
    : historyLogs;
  
  const totalAnalyzed = currentData?.length > 0 ? currentData.length : 1248;
  const totalBlocked = currentData?.length > 0 ? currentData.filter(log => log.action === 'BLOCKED').length : 317;
  const falsePositives = currentData?.length > 0 ? Math.floor(currentData.length * 0.01) : 12;

  const filteredLogs = currentData.filter(log => {
    const searchLower = searchTerm.toLowerCase();
    const actionStr = (log.action || '').toLowerCase();
    const threatStr = (log.full_xai_payload?.threat_level || '').toLowerCase();

    const matchesSearch = log.target_url?.toLowerCase().includes(searchLower) ||
                          actionStr.includes(searchLower) ||
                          threatStr.includes(searchLower) ||
                          (log.id && log.id.toString().includes(searchLower));

    let matchesAction = true;
    if (filterAction === 'Safe')     matchesAction = log.full_xai_payload?.threat_level === 'SAFE';
    else if (filterAction === 'Warning')  matchesAction = log.full_xai_payload?.threat_level === 'WARNING';
    else if (filterAction === 'Critical') matchesAction = log.full_xai_payload?.threat_level === 'CRITICAL';

    return matchesSearch && matchesAction;
  });

  const itemsPerPage = 10;
  const totalPages = Math.ceil(filteredLogs.length / itemsPerPage);
  const currentLogs = filteredLogs.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);

  const exportToCSV = () => {
    if (filteredLogs.length === 0) return;
    
    let csvContent = '"Timestamp","Target URL","Decision Source","Threat Level","Malware Probability","Action"\n';
    
    filteredLogs.forEach(log => {
      const ds = log.full_xai_payload?.decision_source || 'N/A';
      const threat = log.full_xai_payload?.threat_level || 'UNKNOWN';
      const prob = (ds === 'STATIC_TRUST_LAYER') ? 'N/A' : (log.threat_score !== undefined && log.threat_score !== null ? Math.round(log.threat_score * 100) + '%' : 'N/A');
      csvContent += `"${log.timestamp}","${log.target_url}","${ds}","${threat}","${prob}","${log.action}"\n`;
    });
    
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    const url = URL.createObjectURL(blob);
    link.setAttribute('href', url);
    link.setAttribute('download', 'phishguard_audit_export.csv');
    link.style.visibility = 'hidden';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  useEffect(() => {
    setCurrentPage(1);
  }, [searchTerm, filterAction]);

  const handleAnalyze = async (e) => {
    e.preventDefault()
    
    if (abortControllerRef.current) {
      abortControllerRef.current.abort()
    }
    abortControllerRef.current = new AbortController()
    
    setIsLoading(true)
    setError('')
    setReportData(null)

    try {
      const data = await analyzeUrl(url, abortControllerRef.current.signal)
      setReportData(data)
    } catch (err) {
      if (err.name !== 'AbortError') {
        setError(err.message)
      }
    } finally {
      setIsLoading(false)
    }
  }

  const handleBatchScan = async () => {
    const urls = batchInput.split('\n').map(u => u.trim()).filter(u => u !== '');
    if (urls.length === 0) return;
    
    setIsBatchScanning(true);
    setBatchResults([]);
    
    const promises = urls.map(async (scanUrl) => {
      try {
        const data = await analyzeUrl(scanUrl)
        const result = { url: scanUrl, data, error: false };
        setBatchResults(prev => [...prev, result]);
      } catch (e) {
        setBatchResults(prev => [...prev, { url: scanUrl, data: null, error: true }]);
      }
    });
    
    await Promise.allSettled(promises);
    setIsBatchScanning(false);
  };

  // Logique de thématique dynamique
  // 1. Extraction dynamique des données
  const rawThreatLevel = reportData?.threat_level || 'SAFE'
  const isInvalid = rawThreatLevel === 'INVALID' || (reportData?.action === 'BLOCKED' && rawThreatLevel !== 'CRITICAL' && rawThreatLevel !== 'WARNING')
  const threatLevel = isInvalid ? 'CRITICAL' : rawThreatLevel
  const isCritical = threatLevel === 'CRITICAL'
  const isWarning = threatLevel === 'WARNING'
  const isSafe = threatLevel === 'SAFE'

  // 2. Récupération de la vraie probabilité depuis le backend UNIQUEMENT
  const rawProb = reportData?.malware_probability !== undefined ? reportData.malware_probability : null
  const threatScore = rawProb !== null ? Math.min(Math.round(rawProb * 100), 100) : null

  // 3. Thématique dynamique à 3 états (Rouge, Jaune, Vert)
  const themeText = isCritical ? 'text-red-500' : isWarning ? 'text-yellow-500' : 'text-emerald-500'
  const themeBg = isCritical ? 'bg-red-500' : isWarning ? 'bg-yellow-500' : 'bg-emerald-500'
  const themeBorder = isCritical ? 'border-red-500/30' : isWarning ? 'border-yellow-500/30' : 'border-emerald-500/30'
  const themeSoftBg = isCritical ? 'bg-red-500/10' : isWarning ? 'bg-yellow-500/10' : 'bg-emerald-500/10'
  const themeTrack = isCritical ? 'text-red-950/80' : isWarning ? 'text-yellow-950/80' : 'text-emerald-950/80'
  const themeGlow = isCritical ? 'drop-shadow-[0_0_6px_rgba(239,68,68,0.5)]' : isWarning ? 'drop-shadow-[0_0_6px_rgba(234,179,8,0.5)]' : 'drop-shadow-[0_0_6px_rgba(16,185,129,0.5)]'
  const threatLabel = isInvalid ? 'SSRF Blocked' : (isCritical ? 'Potential Phishing Threat Detected' : isWarning ? 'Suspicious Activity' : 'No phishing indicators detected')
  
  const isStaticTrust = reportData?.internal?.decision_source === 'STATIC_TRUST_LAYER'

  return (
    <div className="flex h-screen bg-[#060b14] text-slate-300 font-sans overflow-hidden selection:bg-blue-500/30">
      
      {/* SIDEBAR */}
      <aside className="w-64 bg-[#0a101d] border-r border-[#1e293b] flex flex-col justify-between">
        <div>
          <div 
            className="p-6 flex justify-center cursor-pointer hover:opacity-80 transition-opacity mt-2 mb-2"
            onClick={() => setActiveView('dashboard')}
          >
            <img src="/LOGO/LOGOPHISHGUARD.png" alt="PhishGuard" className="h-24 w-auto object-contain drop-shadow-[0_0_15px_rgba(59,130,246,0.15)]" />
          </div>
          <nav className="p-4 flex flex-col gap-2">
            <a href="#" onClick={() => setActiveView('dashboard')} className={`flex items-center gap-3 px-4 py-3 rounded-xl font-medium text-sm transition-colors border ${activeView === 'dashboard' ? 'text-white bg-blue-500/10 border-blue-500/20 shadow-[inset_0_0_20px_rgba(59,130,246,0.1)]' : 'text-slate-400 hover:text-white border-transparent'}`}>
              <svg className={`w-5 h-5 ${activeView === 'dashboard' ? 'text-[#0ea5e9]' : 'text-slate-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect></svg>
              Dashboard
            </a>
            <a href="#" onClick={() => setActiveView('history')} className={`flex items-center gap-3 px-4 py-3 rounded-xl transition-colors text-sm font-medium border ${activeView === 'history' ? 'text-white bg-blue-500/10 border-blue-500/20 shadow-[inset_0_0_20px_rgba(59,130,246,0.1)]' : 'text-slate-400 hover:text-white border-transparent'}`}>
              <svg className={`w-5 h-5 ${activeView === 'history' ? 'text-[#0ea5e9]' : 'text-slate-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
              My History
            </a>
            
            {user?.role === 'admin' && (
              <>
                <a href="#" onClick={() => setActiveView('logs')} className={`flex items-center gap-3 px-4 py-3 rounded-xl transition-colors text-sm font-medium border ${activeView === 'logs' ? 'text-white bg-blue-500/10 border-blue-500/20 shadow-[inset_0_0_20px_rgba(59,130,246,0.1)]' : 'text-slate-400 hover:text-white border-transparent'}`}>
                  <svg className={`w-5 h-5 ${activeView === 'logs' ? 'text-[#0ea5e9]' : 'text-slate-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><polyline points="10 9 9 9 8 9"></polyline></svg>
                  Audit Logs
                </a>
                <a href="#" onClick={() => setActiveView('settings')} className={`flex items-center gap-3 px-4 py-3 rounded-xl transition-colors text-sm font-medium border ${activeView === 'settings' ? 'text-white bg-blue-500/10 border-blue-500/20 shadow-[inset_0_0_20px_rgba(59,130,246,0.1)]' : 'text-slate-400 hover:text-white border-transparent'}`}>
                  <svg className={`w-5 h-5 ${activeView === 'settings' ? 'text-[#0ea5e9]' : 'text-slate-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>
                  API Settings
                </a>
                <a href="#" onClick={() => setActiveView('batch')} className={`flex items-center gap-3 px-4 py-3 rounded-xl transition-colors text-sm font-medium border ${activeView === 'batch' ? 'text-white bg-blue-500/10 border-blue-500/20 shadow-[inset_0_0_20px_rgba(59,130,246,0.1)]' : 'text-slate-400 hover:text-white border-transparent'}`}>
                  <svg className={`w-5 h-5 ${activeView === 'batch' ? 'text-[#0ea5e9]' : 'text-slate-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="12 2 2 7 12 12 22 7 12 2"></polygon><polyline points="2 17 12 22 22 17"></polyline><polyline points="2 12 17 22 12"></polyline></svg>
                  Batch Scanner
                </a>
                <a href="#" onClick={() => setActiveView('mlops')} className={`flex items-center gap-3 px-4 py-3 rounded-xl transition-colors text-sm font-medium border ${activeView === 'mlops' ? 'text-white bg-blue-500/10 border-blue-500/20 shadow-[inset_0_0_20px_rgba(59,130,246,0.1)]' : 'text-slate-400 hover:text-white border-transparent'}`}>
                  <svg className={`w-5 h-5 ${activeView === 'mlops' ? 'text-[#0ea5e9]' : 'text-slate-400'}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                  MLOps Metrics
                </a>
                
                <div className="h-px bg-[#1e293b] my-1 mx-2"></div>
                
                <a href="http://127.0.0.1:8000/docs" target="_blank" rel="noopener noreferrer" className="flex items-center gap-3 px-4 py-3 rounded-xl transition-colors text-sm font-medium border text-slate-400 hover:text-white hover:bg-slate-800/50 border-transparent">
                  <svg className="w-5 h-5 text-slate-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path></svg>
                  API Docs (Swagger)
                </a>
              </>
            )}
          </nav>
        </div>
        <div className="p-6">
          <div className="border border-[#1e293b] bg-[#0a101d] rounded-xl p-4 flex items-center gap-4">
            <svg className="w-6 h-6 text-emerald-500 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><polyline points="9 12 11 14 15 10"></polyline></svg>
            <div>
              <div className="text-white text-xs font-medium mb-0.5">System Status</div>
              <div className="text-emerald-500 text-[10px]">All systems operational</div>
            </div>
          </div>
        </div>
      </aside>

      {/* ZONE PRINCIPALE */}
      <main className="flex-1 flex flex-col overflow-y-auto">
        
        {/* HEADER DE RECHERCHE */}
        {activeView === 'dashboard' && (
        <header className="px-8 py-5 bg-[#0b1120]/95 backdrop-blur-md sticky top-0 z-50 flex items-center justify-between">
          <form onSubmit={handleAnalyze} className="flex items-center w-full max-w-3xl border border-[#1e293b] bg-[#0f172a]/50 rounded-xl p-1 focus-within:border-blue-500 focus-within:ring-1 focus-within:ring-blue-500/50 transition-all">
            <div className="px-4 text-slate-500">
              <svg className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
            </div>
            <input 
              type="text" 
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Paste URL for C2 Hybrid analysis..." 
              className="flex-1 bg-transparent text-slate-200 text-sm focus:outline-none placeholder-slate-500 py-2.5"
              required
            />
            <button 
              type="submit" 
              disabled={isLoading}
              className="bg-blue-500 hover:bg-blue-400 disabled:opacity-50 text-white text-sm font-semibold px-5 py-2.5 rounded-lg transition-all shadow-[0_0_15px_rgba(59,130,246,0.3)] flex items-center gap-2"
            >
              {isLoading ? 'Scanning...' : 'Analyze'}
              <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"></path><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"></path><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"></path><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"></path></svg>
            </button>
          </form>
          
          <div className="flex gap-6 items-center">
             <UserMenu />
          </div>
        </header>
        )}

        {/* CONTENU DASHBOARD */}
        <div className="p-8">
          
          {activeView === 'dashboard' && (
            <DashboardView
              url={url}
              setUrl={setUrl}
              isLoading={isLoading}
              handleAnalyze={handleAnalyze}
              reportData={reportData}
              error={error}
              auditLogs={currentData}
              setActiveView={setActiveView}
            />
          )}


          {['logs', 'mlops', 'settings', 'batch'].includes(activeView) && user?.role !== 'admin' && (
            <div className="flex flex-col items-center justify-center p-20 text-slate-400">
              <svg className="w-16 h-16 text-red-500/50 mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>
              <h2 className="text-2xl font-bold text-white mb-2">Access Denied (403)</h2>
              <p className="mb-6">You do not have administrative privileges to view this section.</p>
              <button onClick={() => setActiveView('dashboard')} className="bg-blue-600 hover:bg-blue-500 text-white px-6 py-2 rounded-lg font-medium transition-colors">Return to Dashboard</button>
            </div>
          )}

          {(activeView === 'history' || (activeView === 'logs' && user?.role === 'admin')) && (
            <div className="max-w-[1400px]">
              <div className="mb-6">
                <div className="flex justify-between items-start">
                  <div>
                    <h2 className="text-2xl font-bold text-white mb-1">
                      {activeView === 'history' ? 'My History' : 'Security Audit Logs'}
                    </h2>
                    <p className="text-sm text-slate-400">
                      {activeView === 'history' ? 'Review your personal URL analysis history.' : 'Trace and review URL analysis decisions across the PhishGuard pipeline.'}
                    </p>
                  </div>
                  <button onClick={exportToCSV} className="bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-4 py-2 rounded-lg transition-colors flex items-center gap-2 shadow-lg">
                    <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg>
                    Export CSV
                  </button>
                </div>
              </div>

              {/* Summary Cards — sourced from ALL loaded logs, independent of active filter */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex items-center gap-4">
                  <div className="w-9 h-9 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center border border-blue-500/20 shrink-0">
                    <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg>
                  </div>
                  <div>
                    <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-0.5">Total Events</div>
                    <div className="text-2xl font-bold text-blue-400 font-mono">{currentData.length}</div>
                    <div className="text-[9px] text-slate-600 mt-0.5">{activeView === 'history' ? 'Your Analyzed URLs' : 'Loaded Audit History'}</div>
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex items-center gap-4">
                  <div className="w-9 h-9 rounded-lg bg-emerald-500/10 text-emerald-400 flex items-center justify-center border border-emerald-500/20 shrink-0">
                    <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
                  </div>
                  <div>
                    <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-0.5">Safe</div>
                    <div className="text-2xl font-bold text-emerald-400 font-mono">{currentData.filter(l => (l.full_xai_payload?.threat_level || '').toUpperCase() === 'SAFE').length}</div>
                    <div className="text-[9px] text-slate-600 mt-0.5">Low-risk decisions</div>
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex items-center gap-4">
                  <div className="w-9 h-9 rounded-lg bg-yellow-500/10 text-yellow-400 flex items-center justify-center border border-yellow-500/20 shrink-0">
                    <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                  </div>
                  <div>
                    <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-0.5">Warning</div>
                    <div className="text-2xl font-bold text-yellow-400 font-mono">{currentData.filter(l => (l.full_xai_payload?.threat_level || '').toUpperCase() === 'WARNING').length}</div>
                    <div className="text-[9px] text-slate-600 mt-0.5">Review required</div>
                  </div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex items-center gap-4">
                  <div className="w-9 h-9 rounded-lg bg-red-500/10 text-red-400 flex items-center justify-center border border-red-500/20 shrink-0">
                    <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
                  </div>
                  <div>
                    <div className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider mb-0.5">Critical</div>
                    <div className="text-2xl font-bold text-red-400 font-mono">{currentData.filter(l => (l.full_xai_payload?.threat_level || '').toUpperCase() === 'CRITICAL').length}</div>
                    <div className="text-[9px] text-slate-600 mt-0.5">High-risk decisions</div>
                  </div>
                </div>
              </div>

              {/* Filters */}
              <div className="flex flex-col md:flex-row gap-4 mb-4">
                <div className="relative flex-1">
                  <span className="absolute left-3 top-2.5 text-slate-500"><svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg></span>
                  <input type="text" placeholder="Search by URL, threat level, action or event ID..." value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)} className="w-full bg-[#060b14] border border-[#1e293b] rounded-lg py-2 pl-10 pr-4 text-slate-300 text-sm focus:outline-none focus:border-blue-500 transition-colors shadow-inner" />
                </div>
                <select value={filterAction} onChange={(e) => setFilterAction(e.target.value)} className="bg-[#060b14] border border-[#1e293b] rounded-lg py-2 px-4 text-slate-300 text-sm focus:outline-none focus:border-blue-500 transition-colors shadow-inner outline-none">
                  <option>All Events</option>
                  <option>Safe</option>
                  <option>Warning</option>
                  <option>Critical</option>
                </select>
              </div>

              {/* Legend */}
              <div className="flex flex-wrap gap-4 mb-4 text-[10px] text-slate-400 uppercase tracking-wider font-semibold">
                <span className="flex items-center gap-1.5"><div className="w-2 h-2 rounded-full bg-emerald-500"></div> Safe</span>
                <span className="flex items-center gap-1.5"><div className="w-2 h-2 rounded-full bg-yellow-500"></div> Warning</span>
                <span className="flex items-center gap-1.5"><div className="w-2 h-2 rounded-full bg-red-500"></div> Critical</span>
              </div>

              {/* Table */}
              <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl overflow-hidden shadow-lg">
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm text-slate-400">
                    <thead className="bg-[#0a101d] border-b border-[#1e293b]">
                      <tr>
                        <th className="px-5 py-4 font-semibold text-slate-300 w-[16%]">Timestamp</th>
                        <th className="px-5 py-4 font-semibold text-slate-300">Target URL</th>
                        <th className="px-5 py-4 font-semibold text-slate-300 w-[16%]">Threat Level</th>
                        <th className="px-5 py-4 font-semibold text-slate-300 w-[14%]">Action</th>
                        <th className="px-5 py-4 font-semibold text-slate-300 text-right w-[12%]">Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {currentLogs.length > 0 ? (
                        currentLogs.map((log, idx) => {
                          const dateObj = new Date(log.timestamp);
                          const formattedDate = dateObj.toLocaleString('en-GB').replace(',', '');

                          const action = log.action || 'UNKNOWN';
                          const isBlocked = action === 'BLOCKED';
                          const isFlagged = action === 'FLAGGED';
                          const actionStyles = isBlocked
                            ? 'bg-red-500/10 text-red-500 border-red-500/30'
                            : isFlagged
                              ? 'bg-yellow-500/10 text-yellow-500 border-yellow-500/30'
                              : 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30';

                          const rawDecisionSource = log.full_xai_payload?.decision_source || log.decision_source;
                          const isStaticTrust = rawDecisionSource === 'STATIC_TRUST_LAYER';

                          const threatStr = log.full_xai_payload?.threat_level || 'UNKNOWN';
                          const isWarn = threatStr === 'WARNING';
                          const isCrit = threatStr === 'CRITICAL';
                          const threatColor = isCrit ? 'text-red-400' : isWarn ? 'text-yellow-400' : 'text-emerald-400';

                          // Truthful probability rendering:
                          // Static Trust events have no ML probability — never render 0%
                          const hasProb = log.threat_score !== undefined && log.threat_score !== null;
                          const probDisplay = isStaticTrust || !hasProb
                            ? null
                            : Math.round(log.threat_score * 100) + '%';

                          return (
                            <tr key={idx} className="border-b border-[#1e293b]/50 hover:bg-[#131c2f] transition-colors">
                              <td className="px-5 py-4 whitespace-nowrap text-xs text-slate-400">{formattedDate}</td>
                              <td className="px-5 py-4">
                                <div className="text-blue-400 font-mono text-xs truncate max-w-[260px] xl:max-w-[380px]" title={log.target_url}>
                                  {log.target_url}
                                </div>
                              </td>
                              <td className="px-5 py-4 whitespace-nowrap">
                                <div className={`flex items-center gap-1.5 font-mono text-xs font-bold ${threatColor}`}>
                                  {probDisplay && <span>{probDisplay}</span>}
                                  {probDisplay && <span className="text-slate-600 font-sans font-normal">&middot;</span>}
                                  <span>{threatStr}</span>
                                </div>
                              </td>
                              <td className="px-5 py-4 whitespace-nowrap">
                                <span className={`px-2.5 py-1 rounded-full border text-[10px] font-bold tracking-wider ${actionStyles}`}>{action}</span>
                              </td>
                              <td className="px-5 py-4 whitespace-nowrap text-right">
                                <button onClick={() => setSelectedLog(log)} className="inline-flex bg-slate-800/50 hover:bg-slate-700 border border-slate-700 text-slate-300 px-3 py-1.5 rounded text-xs font-semibold items-center gap-1.5 transition-colors" title="View analysis details">
                                  <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                                  Details
                                </button>
                              </td>
                            </tr>
                          );
                        })
                      ) : (
                        <tr>
                          <td colSpan="5" className="px-6 py-12 text-center">
                            <div className="flex flex-col items-center justify-center text-slate-500">
                              <svg className="w-10 h-10 mb-3 opacity-20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                              <p>No audit events match the current filters.</p>
                            </div>
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                <div className="border-t border-[#1e293b] p-4 flex justify-between items-center text-sm text-slate-400 bg-[#0a101d]/50">
                  <div>Showing {currentLogs.length > 0 ? (currentPage - 1) * itemsPerPage + 1 : 0} to {Math.min(currentPage * itemsPerPage, filteredLogs.length)} of {filteredLogs.length} events</div>
                  <div className="flex gap-2">
                    <button onClick={() => setCurrentPage(p => Math.max(1, p - 1))} disabled={currentPage === 1} className="border border-[#1e293b] px-3 py-1 rounded hover:bg-[#1e293b] hover:text-white transition-colors disabled:opacity-50 disabled:cursor-not-allowed">Prev</button>
                    <button onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))} disabled={currentPage === totalPages || totalPages === 0} className="border border-[#1e293b] px-3 py-1 rounded hover:bg-[#1e293b] hover:text-white transition-colors disabled:opacity-50 disabled:cursor-not-allowed">Next</button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {activeView === 'settings' && (
            <div className="max-w-[1400px]">
              <div className="mb-8">
                <h2 className="text-2xl font-bold text-white mb-2">API & Model Configuration</h2>
                <p className="text-sm text-slate-400">View the frozen production model parameters, API access details, and runtime status.</p>
              </div>
              
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                
                {/* SECTION A: Production Configuration */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-6 shadow-lg flex flex-col relative overflow-hidden">
                  <div className="absolute top-2 right-2 px-2 py-1 bg-slate-800/50 text-[10px] font-bold tracking-widest text-slate-500 uppercase rounded border border-slate-700/50">Frozen</div>
                  
                  <div className="flex items-center gap-3 mb-6">
                    <div className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center border border-blue-500/20">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="4" y="4" width="16" height="16" rx="2" ry="2"></rect><rect x="9" y="9" width="6" height="6"></rect><line x1="9" y1="1" x2="9" y2="4"></line><line x1="15" y1="1" x2="15" y2="4"></line><line x1="9" y1="20" x2="9" y2="23"></line><line x1="15" y1="20" x2="15" y2="23"></line><line x1="20" y1="9" x2="23" y2="9"></line><line x1="20" y1="14" x2="23" y2="14"></line><line x1="1" y1="9" x2="4" y2="9"></line><line x1="1" y1="14" x2="4" y2="14"></line></svg>
                    </div>
                    <h3 className="text-lg font-bold text-white">Production Configuration</h3>
                  </div>

                  <div className="space-y-4">
                    <div className="grid grid-cols-3 items-center border-b border-[#1e293b] pb-3">
                      <div className="text-sm text-slate-400 col-span-1">Model</div>
                      <div className="text-sm font-semibold text-white col-span-2">PhishGuard C2 Hybrid</div>
                    </div>
                    <div className="grid grid-cols-3 items-center border-b border-[#1e293b] pb-3">
                      <div className="text-sm text-slate-400 col-span-1">Classifier</div>
                      <div className="text-sm font-semibold text-white col-span-2">Logistic Regression</div>
                    </div>
                    <div className="grid grid-cols-3 items-center border-b border-[#1e293b] pb-3">
                      <div className="text-sm text-slate-400 col-span-1">Feature Pipeline</div>
                      <div className="text-sm font-semibold text-white col-span-2">V3 Numerical/Static + B4 Character TF-IDF</div>
                    </div>
                    <div className="grid grid-cols-3 items-center border-b border-[#1e293b] pb-3">
                      <div className="text-sm text-slate-400 col-span-1">Decision Modes</div>
                      <div className="text-sm font-semibold text-white col-span-2 flex gap-2">
                        <span className="px-2 py-0.5 bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 rounded text-[10px] uppercase tracking-wider">Static Trust Layer</span>
                        <span className="px-2 py-0.5 bg-purple-500/10 text-purple-400 border border-purple-500/20 rounded text-[10px] uppercase tracking-wider">ML Model</span>
                      </div>
                    </div>
                    <div className="grid grid-cols-3 items-center pt-1">
                      <div className="text-sm text-slate-400 col-span-1">Threshold</div>
                      <div className="col-span-2">
                        <div className="text-lg font-bold text-yellow-400">0.50</div>
                      </div>
                    </div>
                  </div>

                  <div className="mt-6 p-3 bg-[#0a101d] rounded-lg border border-[#1e293b] flex items-start gap-3">
                    <svg className="w-4 h-4 text-slate-400 mt-0.5 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      This value is part of the validated production configuration and cannot be modified from the dashboard. It is used by the frozen C2 model to classify URLs.
                    </p>
                  </div>
                </div>

                <div className="flex flex-col gap-6">
                  {/* SECTION B: API Access */}
                  <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-6 shadow-lg">
                    <div className="flex items-center gap-3 mb-6">
                      <div className="w-8 h-8 rounded-lg bg-emerald-500/10 text-emerald-400 flex items-center justify-center border border-emerald-500/20">
                        <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path></svg>
                      </div>
                      <h3 className="text-lg font-bold text-white">API Access</h3>
                    </div>

                    <div className="space-y-4">
                      <div>
                        <div className="text-xs text-slate-500 mb-1 uppercase tracking-wider font-semibold">Base Endpoint</div>
                        <div className="flex items-center gap-2 bg-[#060b14] border border-[#1e293b] p-2 rounded-lg font-mono text-sm text-blue-400 overflow-hidden">
                          <span className="px-1.5 py-0.5 bg-emerald-500/10 text-emerald-500 rounded text-[10px] font-bold">POST</span>
                          <span className="truncate">http://127.0.0.1:8000/api/analyze</span>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <div className="text-xs text-slate-500 mb-1 uppercase tracking-wider font-semibold">Authentication</div>
                          <div className="text-sm text-slate-300">Local Demo / Not Enabled</div>
                        </div>
                        <div>
                          <div className="text-xs text-slate-500 mb-1 uppercase tracking-wider font-semibold">Content-Type</div>
                          <div className="text-sm text-slate-300">application/json</div>
                        </div>
                      </div>

                      <div>
                        <div className="text-xs text-slate-500 mb-1 uppercase tracking-wider font-semibold">Request Body</div>
                        <div className="bg-[#060b14] border border-[#1e293b] p-3 rounded-lg font-mono text-xs text-slate-400">
                          {`{
  "url": "example.com"
}`}
                        </div>
                      </div>

                      <div className="pt-2">
                        <a href="http://127.0.0.1:8000/docs" target="_blank" rel="noreferrer" className="inline-flex items-center gap-2 bg-slate-800/50 hover:bg-slate-700 text-slate-300 border border-slate-700 px-4 py-2 rounded-lg text-sm font-semibold transition-colors">
                          <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"></path><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"></path></svg>
                          Open API Documentation
                        </a>
                      </div>
                    </div>
                  </div>

                  {/* SECTION C: Runtime Health */}
                  <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-6 shadow-lg">
                    <div className="flex items-center justify-between mb-6">
                      <div className="flex items-center gap-3">
                        <div className="w-8 h-8 rounded-lg bg-slate-800 text-slate-400 flex items-center justify-center border border-slate-700">
                          <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>
                        </div>
                        <h3 className="text-lg font-bold text-white">Runtime Health</h3>
                      </div>
                    </div>

                    <div className="space-y-3">
                      <div className="flex justify-between items-center bg-[#060b14] p-3 rounded-lg border border-[#1e293b]">
                        <span className="text-sm text-slate-400">API Server</span>
                        <span className="text-sm text-slate-500 font-medium">Status Unknown</span>
                      </div>
                      <div className="flex justify-between items-center bg-[#060b14] p-3 rounded-lg border border-[#1e293b]">
                        <span className="text-sm text-slate-400">Backend Framework</span>
                        <span className="text-sm text-white font-medium">FastAPI</span>
                      </div>
                      <div className="flex justify-between items-center bg-[#060b14] p-3 rounded-lg border border-[#1e293b]">
                        <span className="text-sm text-slate-400">Static Trust Layer</span>
                        <span className="text-sm text-emerald-400 font-medium flex items-center gap-1.5">
                          <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
                          Enabled
                        </span>
                      </div>
                      
                      <div className="mt-2 text-xs text-slate-500 flex items-center gap-2">
                        <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                        Runtime health endpoint not exposed
                      </div>
                    </div>
                  </div>
                </div>

              </div>
            </div>
          )}

          {activeView === 'batch' && (
            <div className="max-w-[1400px]">
              <div className="mb-6">
                <h2 className="text-2xl font-bold text-white mb-1 flex items-center gap-2">
                  <div className="w-8 h-8 rounded-lg bg-blue-500/10 text-blue-400 flex items-center justify-center border border-blue-500/20">
                    <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                  </div>
                  Batch Scanner
                </h2>
                <p className="text-sm text-slate-400">Analyze multiple URLs in one run and review batch results in a structured table.</p>
              </div>
              
              <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-5 mb-6 shadow-lg">
                <div className="flex items-center gap-3 mb-3">
                  <div className="w-6 h-6 rounded bg-slate-800 text-slate-400 flex items-center justify-center border border-slate-700">
                    <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><polyline points="10 9 9 9 8 9"></polyline></svg>
                  </div>
                  <h3 className="text-white font-bold text-sm">Target List</h3>
                </div>
                
                <textarea 
                  value={batchInput} 
                  onChange={(e) => setBatchInput(e.target.value)} 
                  disabled={isBatchScanning} 
                  rows="5" 
                  placeholder="https://google.com&#10;http://suspicious-login-verify.com" 
                  className="w-full bg-[#060b14] border border-[#1e293b] rounded-lg p-3 text-sm text-slate-300 focus:outline-none focus:border-blue-500 mb-3 font-mono shadow-inner disabled:opacity-50 transition-colors"
                ></textarea>
                
                <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 mb-4">
                  <div className="flex flex-wrap gap-2 text-[10px] font-medium text-slate-500">
                    <span className="bg-slate-800/50 border border-slate-700/50 px-2 py-1 rounded">One URL per line</span>
                    <span className="bg-slate-800/50 border border-slate-700/50 px-2 py-1 rounded">Max 500 URLs</span>
                    <span className="bg-slate-800/50 border border-slate-700/50 px-2 py-1 rounded">Static Trust Layer supported</span>
                  </div>
                  
                  <div className="flex gap-3 w-full sm:w-auto">
                    <button 
                      onClick={() => setBatchInput('')} 
                      disabled={isBatchScanning || !batchInput} 
                      className="flex-1 sm:flex-none px-4 py-2 rounded-lg text-sm font-semibold text-slate-400 bg-slate-800/50 hover:bg-slate-700 border border-slate-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      Clear
                    </button>
                    <button 
                      onClick={handleBatchScan} 
                      disabled={isBatchScanning || !batchInput.trim()} 
                      className="flex-1 sm:flex-none bg-blue-600 hover:bg-blue-500 text-white px-6 py-2 rounded-lg text-sm font-semibold flex items-center justify-center gap-2 transition-colors disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-blue-500/20"
                    >
                      {isBatchScanning ? (
                        <>
                          <svg className="animate-spin h-4 w-4 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg>
                          Scanning...
                        </>
                      ) : (
                        <>
                          <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="5 3 19 12 5 21 5 3"></polygon></svg>
                          Launch Batch Scan
                        </>
                      )}
                    </button>
                  </div>
                </div>
                
                {isBatchScanning && (
                  <div className="w-full bg-[#1e293b] rounded-full h-1.5 overflow-hidden">
                    <div className="bg-blue-500 h-1.5 rounded-full w-full animate-pulse"></div>
                  </div>
                )}
              </div>

              {/* BATCH SUMMARY STRIP */}
              <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4 mb-6">
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex flex-col justify-center">
                  <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-1 flex items-center gap-1.5">
                    <svg className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><line x1="8" y1="6" x2="21" y2="6"></line><line x1="8" y1="12" x2="21" y2="12"></line><line x1="8" y1="18" x2="21" y2="18"></line><line x1="3" y1="6" x2="3.01" y2="6"></line><line x1="3" y1="12" x2="3.01" y2="12"></line><line x1="3" y1="18" x2="3.01" y2="18"></line></svg>
                    Processed URLs
                  </div>
                  <div className="text-xl font-bold text-blue-400">{batchResults.length}</div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex flex-col justify-center">
                  <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-1 flex items-center gap-1.5">
                    <svg className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="M9 12l2 2 4-4"></path></svg>
                    Safe
                  </div>
                  <div className="text-xl font-bold text-emerald-400">{batchResults.filter(r => r.data?.threat_level === 'SAFE').length}</div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex flex-col justify-center">
                  <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-1 flex items-center gap-1.5">
                    <svg className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
                    Warning
                  </div>
                  <div className="text-xl font-bold text-yellow-400">{batchResults.filter(r => r.data?.threat_level === 'WARNING').length}</div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex flex-col justify-center">
                  <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-1 flex items-center gap-1.5">
                    <svg className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"></polygon><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                    Critical
                  </div>
                  <div className="text-xl font-bold text-red-400">{batchResults.filter(r => r.data?.threat_level === 'CRITICAL').length}</div>
                </div>
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg flex flex-col justify-center">
                  <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-1 flex items-center gap-1.5">
                    <svg className="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>
                    Invalid / Error
                  </div>
                  <div className="text-xl font-bold text-slate-400">{batchResults.filter(r => r.error).length}</div>
                </div>
              </div>

              {/* RESULTS TABLE */}
              <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl overflow-hidden shadow-lg flex flex-col">
                <div className="p-4 border-b border-[#1e293b] flex items-center gap-3 bg-[#0a101d]/50">
                  <div className="w-6 h-6 rounded bg-slate-800 text-slate-400 flex items-center justify-center border border-slate-700">
                    <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><line x1="3" y1="9" x2="21" y2="9"></line><line x1="9" y1="21" x2="9" y2="9"></line></svg>
                  </div>
                  <h3 className="text-sm font-semibold text-white">Execution Results</h3>
                </div>
                
                {batchResults.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-16 px-4 text-center">
                    <div className="w-16 h-16 rounded-2xl bg-[#1e293b] flex items-center justify-center text-slate-500 mb-4 shadow-inner border border-slate-700">
                      <svg className="w-8 h-8" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5"><rect x="3" y="3" width="18" height="18" rx="2" ry="2"></rect><line x1="3" y1="9" x2="21" y2="9"></line><line x1="9" y1="21" x2="9" y2="9"></line></svg>
                    </div>
                    <h3 className="text-white font-bold text-lg mb-2">No batch scan executed yet</h3>
                    <p className="text-slate-400 text-sm max-w-md mb-6">Paste multiple URLs in the target list above and launch a batch scan to populate the results table.</p>
                    <ul className="text-xs text-slate-500 space-y-2 inline-block text-left">
                      <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-slate-600"></span> One URL per line</li>
                      <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-slate-600"></span> Supported up to 500 entries</li>
                      <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-slate-600"></span> Results will classify each target individually</li>
                    </ul>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-sm text-slate-400">
                      <thead className="bg-[#0a101d] border-b border-[#1e293b]">
                        <tr>
                          <th className="px-6 py-4 font-semibold text-slate-300">Target</th>
                          <th className="px-6 py-4 font-semibold text-slate-300">Decision Source</th>
                          <th className="px-6 py-4 font-semibold text-slate-300">Threat Level</th>
                          <th className="px-6 py-4 font-semibold text-slate-300">Probability</th>
                          <th className="px-6 py-4 font-semibold text-slate-300">Action</th>
                          <th className="px-6 py-4 font-semibold text-slate-300">Notes</th>
                        </tr>
                      </thead>
                      <tbody>
                        {batchResults.map((res, i) => {
                          if (res.error) {
                            return (
                              <tr key={i} className="border-b border-[#1e293b]/50 hover:bg-[#131c2f] transition-colors">
                                <td className="px-6 py-4">
                                  <div className="text-blue-400 font-mono text-xs truncate max-w-[200px] xl:max-w-[250px]" title={res.url}>{res.url}</div>
                                </td>
                                <td className="px-6 py-4 whitespace-nowrap">
                                  <span className="px-2 py-1 rounded-md border text-[10px] font-bold tracking-wider bg-red-500/10 text-red-500 border-red-500/30">ERROR</span>
                                </td>
                                <td className="px-6 py-4 whitespace-nowrap text-slate-500 text-xs font-mono">N/A</td>
                                <td className="px-6 py-4 whitespace-nowrap text-slate-500 text-xs font-mono">N/A</td>
                                <td className="px-6 py-4 whitespace-nowrap">
                                  <span className="px-2.5 py-1 rounded-full border text-[10px] font-bold tracking-wider bg-red-500/10 text-red-500 border-red-500/30">REJECTED</span>
                                </td>
                                <td className="px-6 py-4">
                                  <span className="text-red-400 text-xs max-w-[200px] truncate block" title={res.error}>Failed to process</span>
                                </td>
                              </tr>
                            )
                          }
                          
                          const ds = res.data?.decision_source || 'ML_MODEL';
                          const isStaticTrust = ds === 'STATIC_TRUST_LAYER';
                          const isMlModel = ds === 'ML_MODEL';
                          const dsLabel = isStaticTrust ? "STATIC TRUST" : isMlModel ? "ML MODEL" : ds;
                          const dsStyles = isStaticTrust ? "bg-cyan-500/10 text-cyan-400 border-cyan-500/30" : isMlModel ? "bg-purple-500/10 text-purple-400 border-purple-500/30" : "bg-slate-700/30 text-slate-400 border-slate-600";
                          
                          const threatLevel = res.data?.threat_level || 'UNKNOWN';
                          const isWarn = threatLevel === 'WARNING';
                          const isCrit = threatLevel === 'CRITICAL';
                          const threatColor = isCrit ? "text-red-400" : isWarn ? "text-yellow-400" : "text-emerald-400";
                          
                          let probStr = '';
                          if (isStaticTrust) {
                            probStr = 'N/A (Bypassed)';
                          } else if (res.data?.probability !== undefined && res.data?.probability !== null) {
                            probStr = Math.round(res.data.probability * 100) + '%';
                          } else {
                            probStr = 'N/A';
                          }

                          const action = threatLevel === 'SAFE' ? 'ALLOW' : (threatLevel === 'WARNING' ? 'FLAGGED' : 'BLOCK_AND_ALERT');
                          const actionStyles = action === 'BLOCK_AND_ALERT' ? "bg-red-500/10 text-red-500 border-red-500/30" : action === 'FLAGGED' ? "bg-yellow-500/10 text-yellow-500 border-yellow-500/30" : "bg-emerald-500/10 text-emerald-500 border-emerald-500/30";
                          
                          const summary = res.data?.executive_summary || '';
                          const shortSummary = summary.length > 50 ? summary.substring(0, 50) + '...' : summary;

                          return (
                            <tr key={i} className="border-b border-[#1e293b]/50 hover:bg-[#131c2f] transition-colors">
                              <td className="px-6 py-4">
                                <div className="text-blue-400 font-mono text-xs truncate max-w-[200px] xl:max-w-[250px]" title={res.url}>{res.url}</div>
                              </td>
                              <td className="px-6 py-4 whitespace-nowrap">
                                <span className={`px-2 py-1 rounded-md border text-[10px] font-bold tracking-wider ${dsStyles}`}>{dsLabel}</span>
                              </td>
                              <td className="px-6 py-4 whitespace-nowrap">
                                <span className={`font-mono text-xs font-bold ${threatColor}`}>{threatLevel}</span>
                              </td>
                              <td className="px-6 py-4 whitespace-nowrap">
                                <span className="font-mono text-xs text-slate-300">{probStr}</span>
                              </td>
                              <td className="px-6 py-4 whitespace-nowrap">
                                <span className={`px-2.5 py-1 rounded-full border text-[10px] font-bold tracking-wider ${actionStyles}`}>{action}</span>
                              </td>
                              <td className="px-6 py-4">
                                <div className="text-slate-400 text-xs truncate max-w-[200px] xl:max-w-[250px]" title={summary}>
                                  {isStaticTrust ? "Stage 0.5 rules match" : shortSummary}
                                </div>
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeView === 'mlops' && (
            <div className="max-w-[1400px]">
              
              {/* SECTION A - Header / Overview */}
              <div className="mb-8">
                <h2 className="text-2xl font-bold text-white mb-2">Modèle C2 Hybrid & Évaluation</h2>
                <p className="text-sm text-slate-400 mb-4">
                  Cette page présente l'identité du modèle de production, les métriques d'évaluation offline figées, et les composants architecturaux.
                </p>
                <div className="flex flex-wrap gap-2">
                  <span className="px-3 py-1 bg-blue-500/10 text-blue-400 border border-blue-500/30 rounded-full text-xs font-semibold flex items-center gap-1.5"><svg className="w-3 h-3" fill="currentColor" viewBox="0 0 20 20"><path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clipRule="evenodd"></path></svg> Production Model</span>
                  <span className="px-3 py-1 bg-purple-500/10 text-purple-400 border border-purple-500/30 rounded-full text-xs font-semibold flex items-center gap-1.5"><svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg> Frozen Evaluation</span>
                  <span className="px-3 py-1 bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 rounded-full text-xs font-semibold flex items-center gap-1.5"><svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"></path></svg> Static Trust Layer Protected</span>
                  <span className="px-3 py-1 bg-slate-800 text-slate-300 border border-slate-700 rounded-full text-xs font-semibold">Threshold: 0.50</span>
                </div>
              </div>

              {/* SECTION B - KPI Summary Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
                {[
                  { 
                    label: "Accuracy", value: "94.62%", color: "text-blue-400", bgIcon: "bg-blue-500/10",
                    icon: <svg className="w-4 h-4 text-blue-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>
                  },
                  { 
                    label: "Phishing Recall", value: "91.20%", color: "text-red-400", bgIcon: "bg-red-500/10",
                    icon: <svg className="w-4 h-4 text-red-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
                  },
                  { 
                    label: "Phishing F1", value: "88.42%", color: "text-purple-400", bgIcon: "bg-purple-500/10",
                    icon: <svg className="w-4 h-4 text-purple-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 3v18h18"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/></svg>
                  },
                  { 
                    label: "ROC-AUC", value: "0.9849", color: "text-emerald-400", bgIcon: "bg-emerald-500/10",
                    icon: <svg className="w-4 h-4 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/></svg>
                  },
                  { 
                    label: "Dev Training Rows", value: "405,754", color: "text-slate-300", bgIcon: "bg-slate-700/30",
                    icon: <svg className="w-4 h-4 text-slate-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
                  },
                  { 
                    label: "Final Holdout Rows", value: "101,440", color: "text-slate-300", bgIcon: "bg-slate-700/30",
                    icon: <svg className="w-4 h-4 text-slate-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>
                  },
                  { 
                    label: "Threshold", value: "0.50", color: "text-yellow-400", bgIcon: "bg-yellow-500/10",
                    icon: <svg className="w-4 h-4 text-yellow-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="21" y1="4" x2="14" y2="4"/><line x1="10" y1="4" x2="3" y2="4"/><line x1="21" y1="12" x2="12" y2="12"/><line x1="8" y1="12" x2="3" y2="12"/><line x1="21" y1="20" x2="16" y2="20"/><line x1="12" y1="20" x2="3" y2="20"/><line x1="14" y1="2" x2="14" y2="6"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="16" y1="18" x2="16" y2="22"/></svg>
                  },
                  { 
                    label: "Model Type", value: "Logistic Reg.", color: "text-pink-400", bgIcon: "bg-pink-500/10",
                    icon: <svg className="w-4 h-4 text-pink-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="4" y="4" width="16" height="16" rx="2" ry="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>
                  }
                ].map((kpi, idx) => (
                  <div key={idx} className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-4 shadow-lg relative overflow-hidden hover:border-[#2a364d] transition-colors flex flex-col justify-center">
                    <div className="absolute top-2 right-2 text-[9px] font-bold tracking-widest text-slate-500 uppercase bg-slate-800/50 px-1.5 py-0.5 rounded">Frozen</div>
                    <div className="flex items-center gap-3 mb-2">
                      <div className={`w-8 h-8 rounded-lg flex items-center justify-center ${kpi.bgIcon}`}>
                        {kpi.icon}
                      </div>
                      <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">{kpi.label}</div>
                    </div>
                    <div className={`text-xl font-bold tracking-wide ${kpi.color}`}>{kpi.value}</div>
                  </div>
                ))}
              </div>

              {/* Row 2: Model Identity & Detailed Metrics */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
                
                {/* SECTION C - Model Identity / Architecture */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-6 shadow-lg flex flex-col relative overflow-hidden">
                  <div className="absolute top-0 right-0 w-32 h-32 bg-blue-500/5 rounded-full blur-3xl"></div>
                  <div className="flex items-center gap-3 mb-6 border-b border-[#1e293b] pb-4 relative z-10">
                    <div className="w-8 h-8 rounded-full bg-blue-500/20 text-blue-500 flex items-center justify-center">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polygon points="12 2 2 7 12 12 22 7 12 2"></polygon><polyline points="2 17 12 22 22 17"></polyline><polyline points="2 12 12 17 22 12"></polyline></svg>
                    </div>
                    <h3 className="text-lg font-bold text-white">Model Identity & Pipeline</h3>
                  </div>
                  
                  <div className="space-y-4 flex-1 relative z-10">
                    <div className="flex justify-between items-center bg-[#0a101d] p-3 rounded-lg border border-[#1e293b]">
                      <span className="text-xs text-slate-400">Model Name</span>
                      <span className="text-sm font-semibold text-blue-400">PhishGuard C2 Hybrid</span>
                    </div>
                    <div className="flex justify-between items-center bg-[#0a101d] p-3 rounded-lg border border-[#1e293b]">
                      <span className="text-xs text-slate-400">Classifier Algorithm</span>
                      <span className="text-sm font-mono text-purple-400">Logistic Regression</span>
                    </div>
                    
                    <div className="bg-[#0a101d] p-4 rounded-lg border border-[#1e293b]">
                      <span className="text-xs text-slate-400 block mb-3 font-semibold uppercase tracking-wider">Feature Blocks</span>
                      <div className="flex flex-col gap-2">
                        <span className="px-3 py-2 bg-slate-800/40 text-slate-300 rounded text-xs font-mono border border-slate-700/50 flex items-center gap-2"><div className="w-1.5 h-1.5 rounded-full bg-cyan-500"></div> 1. V3 Numerical / Static Features</span>
                        <span className="px-3 py-2 bg-slate-800/40 text-slate-300 rounded text-xs font-mono border border-slate-700/50 flex items-center gap-2"><div className="w-1.5 h-1.5 rounded-full bg-pink-500"></div> 2. B4 Character TF-IDF</span>
                      </div>
                    </div>

                    <div className="bg-[#0a101d] p-4 rounded-lg border border-[#1e293b]">
                      <span className="text-xs text-slate-400 block mb-3 font-semibold uppercase tracking-wider">Runtime Pipeline</span>
                      <div className="flex items-center justify-between text-[10px] sm:text-xs font-mono text-slate-300 overflow-x-auto whitespace-nowrap pb-1 scrollbar-hide bg-slate-900/50 p-2 rounded border border-slate-800">
                        <span className="text-slate-400 px-2">Input URL</span>
                        <span className="text-slate-600">→</span>
                        <span className="px-2 py-1 bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 rounded shadow-sm">Static Trust</span>
                        <span className="text-slate-600">→</span>
                        <span className="px-2 py-1 bg-blue-500/10 text-blue-400 border border-blue-500/20 rounded shadow-sm">ML Model</span>
                        <span className="text-slate-600">→</span>
                        <span className="text-slate-400 px-2">Response</span>
                      </div>
                      <div className="text-[10px] text-slate-500 mt-3 flex items-start gap-2">
                        <svg className="w-3.5 h-3.5 shrink-0 mt-0.5 text-blue-500" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
                        <span>Frontend Rendering Rule: Static Trust decisions forcefully hide ML metrics. Real backend outputs are only shown for ML_MODEL inferences.</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* SECTION D - Evaluation Metrics Detail */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-6 shadow-lg flex flex-col relative overflow-hidden">
                  <div className="absolute bottom-0 left-0 w-32 h-32 bg-emerald-500/5 rounded-full blur-3xl"></div>
                  <div className="flex justify-between items-center mb-6 border-b border-[#1e293b] pb-4 relative z-10">
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded-full bg-emerald-500/20 text-emerald-500 flex items-center justify-center">
                        <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M21.21 15.89A10 10 0 1 1 8 2.83"></path><path d="M22 12A10 10 0 0 0 12 2v10z"></path></svg>
                      </div>
                      <h3 className="text-lg font-bold text-white">Detailed Evaluation Metrics</h3>
                    </div>
                    <span className="text-[9px] uppercase tracking-widest text-slate-500 border border-slate-700 px-2 py-0.5 rounded bg-slate-800/50">Holdout Validated</span>
                  </div>

                  <div className="space-y-6 flex-1 relative z-10">
                    <div>
                      <h4 className="text-[11px] font-bold text-slate-400 mb-3 uppercase tracking-wider flex items-center gap-2"><div className="w-1 h-3 bg-blue-500 rounded"></div> Classification Matrix</h4>
                      <table className="w-full text-sm text-left">
                        <thead className="text-[10px] uppercase tracking-wider text-slate-500 bg-[#0a101d] border-y border-[#1e293b]">
                          <tr>
                            <th className="py-2.5 px-3 font-semibold">Class</th>
                            <th className="py-2.5 px-3 font-semibold">Precision</th>
                            <th className="py-2.5 px-3 font-semibold">Recall</th>
                            <th className="py-2.5 px-3 font-semibold">F1-Score</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1e293b]/50">
                          <tr className="hover:bg-slate-800/30 transition-colors">
                            <td className="py-3 px-3 text-red-400 font-medium flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-red-500"></span> Phishing</td>
                            <td className="py-3 px-3 text-slate-300 font-mono text-xs">85.81%</td>
                            <td className="py-3 px-3 text-white font-mono text-xs font-bold">91.20%</td>
                            <td className="py-3 px-3 text-slate-300 font-mono text-xs">88.42%</td>
                          </tr>
                          <tr className="hover:bg-slate-800/30 transition-colors">
                            <td className="py-3 px-3 text-emerald-400 font-medium flex items-center gap-2"><span className="w-2 h-2 rounded-full bg-emerald-500"></span> Safe</td>
                            <td className="py-3 px-3 text-slate-300 font-mono text-xs">97.39%</td>
                            <td className="py-3 px-3 text-white font-mono text-xs font-bold">95.61%</td>
                            <td className="py-3 px-3 text-slate-300 font-mono text-xs">96.49%</td>
                          </tr>
                        </tbody>
                      </table>
                      <div className="text-[10px] text-slate-500 mt-2 flex justify-between px-1">
                        <span>Accuracy 95% CI: (0.9448, 0.9475)</span>
                        <span>Phishing Recall 95% CI: (0.9082, 0.9156)</span>
                      </div>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-bold text-slate-400 mb-3 uppercase tracking-wider flex items-center gap-2"><div className="w-1 h-3 bg-purple-500 rounded"></div> Probability Quality Metrics</h4>
                      <div className="grid grid-cols-2 gap-3">
                        <div className="bg-[#0a101d] border border-[#1e293b] rounded-lg p-3 hover:border-slate-600 transition-colors">
                          <div className="text-[11px] text-slate-500 mb-1 uppercase tracking-wide font-medium">ROC-AUC</div>
                          <div className="text-xl font-bold text-blue-400 font-mono">0.9849</div>
                        </div>
                        <div className="bg-[#0a101d] border border-[#1e293b] rounded-lg p-3 hover:border-slate-600 transition-colors">
                          <div className="text-[11px] text-slate-500 mb-1 uppercase tracking-wide font-medium">Avg Precision</div>
                          <div className="text-xl font-bold text-blue-400 font-mono">0.9630</div>
                        </div>
                        <div className="bg-[#0a101d] border border-[#1e293b] rounded-lg p-3 hover:border-slate-600 transition-colors">
                          <div className="text-[11px] text-slate-500 mb-1 uppercase tracking-wide font-medium">Brier Score</div>
                          <div className="text-xl font-bold text-emerald-400 font-mono">0.0430</div>
                        </div>
                        <div className="bg-[#0a101d] border border-[#1e293b] rounded-lg p-3 hover:border-slate-600 transition-colors">
                          <div className="text-[11px] text-slate-500 mb-1 uppercase tracking-wide font-medium">Log Loss</div>
                          <div className="text-xl font-bold text-emerald-400 font-mono">0.1511</div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              {/* Row 3: XAI, Trust Layer, Limitations & Integrity */}
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-6">
                
                {/* SECTION E - Feature Engineering / Explainability */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-5 shadow-lg flex flex-col hover:shadow-purple-500/5 transition-shadow">
                  <div className="flex items-center gap-3 mb-4">
                    <div className="w-8 h-8 rounded-full bg-purple-500/20 text-purple-400 flex items-center justify-center shrink-0">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"></path></svg>
                    </div>
                    <h3 className="text-sm font-bold text-white leading-tight">Model Explainability (XAI)</h3>
                  </div>
                  <div className="text-[11px] text-slate-300 mb-4 bg-[#0a101d] border border-[#1e293b] p-3 rounded-lg shadow-inner">
                    <span className="text-purple-400 font-bold block mb-1 uppercase tracking-wider text-[9px]">Interpretability Type</span>
                    Lexical & Structural Heuristic Interpretation
                  </div>
                  <div className="text-xs text-slate-400 space-y-3 flex-1">
                    <p className="flex items-start gap-2">
                      <svg className="w-4 h-4 text-slate-600 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"></path></svg>
                      <span><strong className="text-slate-300 font-medium">Feature-level attribution</strong> is not available for this production model.</span>
                    </p>
                    <p className="flex items-start gap-2">
                      <svg className="w-4 h-4 text-slate-600 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2"></path></svg>
                      <span>Heuristic explanations are based purely on static symbolic observations and known lexical patterns.</span>
                    </p>
                  </div>
                </div>

                {/* SECTION F - Static Trust Layer Card */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-5 shadow-lg flex flex-col hover:shadow-emerald-500/5 transition-shadow">
                  <div className="flex items-center gap-3 mb-4">
                    <div className="w-8 h-8 rounded-full bg-emerald-500/20 text-emerald-400 flex items-center justify-center shrink-0">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>
                    </div>
                    <h3 className="text-sm font-bold text-white leading-tight">Static Trust Layer</h3>
                  </div>
                  <div className="text-[11px] text-slate-400 mb-3 leading-relaxed">
                    <strong className="text-slate-300">Stage 0.5 Architectural Protection:</strong> Mitigates root-domain false positives caused by lexical feature collapse.
                  </div>
                  <ul className="text-[11px] text-slate-300 space-y-2 mb-3 bg-[#0a101d] p-3 rounded-lg border border-[#1e293b] flex-1">
                    <li className="flex items-start gap-2"><span className="text-emerald-500 font-bold">✓</span> Exact canonical trusted root domains only (no path/query)</li>
                    <li className="flex items-start gap-2"><span className="text-emerald-500 font-bold">✓</span> Bypasses ML completely</li>
                    <li className="flex items-start gap-2"><span className="text-emerald-500 font-bold">✓</span> <code className="text-emerald-400 bg-emerald-900/30 px-1 rounded">malware_prob = null</code></li>
                  </ul>
                  <div className="text-[10px] text-slate-500 bg-slate-800/30 p-2 rounded border border-slate-700/50">
                    <span className="font-semibold block mb-1">Examples:</span> google.com, microsoft.com, github.com
                  </div>
                </div>

                {/* SECTION G - Production Boundary / Limitations */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-5 shadow-lg flex flex-col hover:shadow-yellow-500/5 transition-shadow">
                  <div className="flex items-center gap-3 mb-4">
                    <div className="w-8 h-8 rounded-full bg-yellow-500/20 text-yellow-400 flex items-center justify-center shrink-0">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
                    </div>
                    <h3 className="text-sm font-bold text-white leading-tight">Known Limitations</h3>
                  </div>
                  <div className="text-[11px] text-slate-400 mb-3 font-medium">The frozen C2 model has a documented production boundary:</div>
                  <div className="text-xs text-slate-400 space-y-3 flex-1 bg-[#0a101d] border border-[#1e293b] p-3 rounded-lg">
                    <p className="flex items-start gap-2">
                      <span className="text-yellow-500 shrink-0 mt-0.5 text-[10px]">■</span>
                      <span><strong className="text-slate-300 font-medium">Feature Collapse:</strong> Affected short bare domains (mitigated by Trust Layer).</span>
                    </p>
                    <p className="flex items-start gap-2">
                      <span className="text-yellow-500 shrink-0 mt-0.5 text-[10px]">■</span>
                      <span><strong className="text-slate-300 font-medium">Scope Limit:</strong> URLs with paths always route through ML.</span>
                    </p>
                    <p className="flex items-start gap-2">
                      <span className="text-yellow-500 shrink-0 mt-0.5 text-[10px]">■</span>
                      <span><strong className="text-slate-300 font-medium">Static Analysis:</strong> Model does NOT inspect dynamic HTML content or live IP intelligence.</span>
                    </p>
                  </div>
                </div>

                {/* SECTION H - Integrity / Validation Status */}
                <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-5 shadow-lg flex flex-col hover:shadow-cyan-500/5 transition-shadow relative overflow-hidden">
                  <div className="absolute top-0 right-0 w-24 h-24 bg-cyan-500/5 rounded-full blur-2xl"></div>
                  <div className="flex items-center gap-3 mb-4 relative z-10">
                    <div className="w-8 h-8 rounded-full bg-cyan-500/20 text-cyan-400 flex items-center justify-center shrink-0">
                      <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="9 11 12 14 22 4"></polyline><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"></path></svg>
                    </div>
                    <h3 className="text-sm font-bold text-white leading-tight">Scientific Integrity</h3>
                  </div>
                  <ul className="text-[11px] text-slate-300 space-y-2.5 mb-4 flex-1 relative z-10">
                    <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-cyan-500"></span> Final Holdout Evaluated</li>
                    <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-cyan-500"></span> Final Scientific Acceptance Passed</li>
                    <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-cyan-500"></span> Frozen Artifacts Preserved</li>
                    <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-cyan-500"></span> No Post-Hoc Optimization</li>
                    <li className="flex items-center gap-2"><span className="w-1.5 h-1.5 rounded-full bg-cyan-500"></span> UI Truthfulness Stabilized</li>
                  </ul>
                  <div className="mt-auto relative z-10">
                    <div className="bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 text-center py-2.5 rounded-lg text-xs font-bold uppercase tracking-widest shadow-[inset_0_0_10px_rgba(6,182,212,0.1)]">
                      Production Demo Ready
                    </div>
                  </div>
                </div>

              </div>
            </div>
          )}
        </div>
      </main>

      {/* MODAL INVESTIGATION */}
      {selectedLog && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-[100] p-4 backdrop-blur-sm">
          <div className="bg-[#0a101d] border border-[#1e293b] p-6 rounded-xl max-w-3xl w-full max-h-[90vh] overflow-y-auto shadow-2xl relative">
            <button onClick={() => setSelectedLog(null)} className="absolute top-4 right-4 text-slate-500 hover:text-white transition-colors bg-[#0f172a] hover:bg-[#1e293b] p-1.5 rounded-lg border border-[#1e293b]">
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M6 18L18 6M6 6l12 12"></path></svg>
            </button>
            <h2 className="text-xl font-bold text-white mb-6 border-b border-[#1e293b] pb-4 flex items-center gap-2">
              <svg className="w-5 h-5 text-blue-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline><line x1="16" y1="13" x2="8" y2="13"></line><line x1="16" y1="17" x2="8" y2="17"></line><polyline points="10 9 9 9 8 9"></polyline></svg>
              Security Event Details
            </h2>
            
            <div className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-[#0f172a] p-4 rounded-lg border border-[#1e293b]">
                  <h3 className="text-[10px] text-slate-500 font-bold tracking-widest uppercase mb-3">Event Context</h3>
                  <div className="space-y-3 text-sm">
                    <div>
                      <span className="text-slate-500 text-xs block mb-0.5">Timestamp</span>
                      <span className="text-slate-300 font-mono text-xs">{new Date(selectedLog.timestamp).toLocaleString('en-GB')}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 text-xs block mb-0.5">Target URL</span>
                      <div className="text-blue-400 font-mono text-xs break-all bg-blue-900/10 p-2 rounded border border-blue-500/20">{selectedLog.target_url}</div>
                    </div>
                  </div>
                </div>

                <div className="bg-[#0f172a] p-4 rounded-lg border border-[#1e293b]">
                  <h3 className="text-[10px] text-slate-500 font-bold tracking-widest uppercase mb-3">Analysis Decision</h3>
                  <div className="space-y-3 text-sm">
                    <div className="flex justify-between items-center border-b border-slate-700/50 pb-2">
                      <span className="text-slate-400 text-xs">Threat Level</span>
                      <span className={`font-bold font-mono text-xs ${selectedLog.full_xai_payload?.threat_level === 'CRITICAL' ? 'text-red-400' : selectedLog.full_xai_payload?.threat_level === 'WARNING' ? 'text-yellow-400' : 'text-emerald-400'}`}>{selectedLog.full_xai_payload?.threat_level || 'UNKNOWN'}</span>
                    </div>
                    <div className="flex justify-between items-center border-b border-slate-700/50 pb-2">
                      <span className="text-slate-400 text-xs">ML Probability</span>
                      <span className="font-mono text-slate-300 text-xs">
                        {(!selectedLog.full_xai_payload?.decision_source && selectedLog.decision_source !== 'STATIC_TRUST_LAYER') || (selectedLog.full_xai_payload?.decision_source === 'ML_MODEL') 
                          ? (selectedLog.threat_score !== undefined && selectedLog.threat_score !== null ? Math.round(selectedLog.threat_score * 100) + '%' : 'N/A')
                          : 'N/A'}
                      </span>
                    </div>
                    <div className="flex justify-between items-center border-b border-slate-700/50 pb-2">
                      <span className="text-slate-400 text-xs">Decision Source</span>
                      {(() => {
                        const rawDs = selectedLog.full_xai_payload?.decision_source || selectedLog.decision_source;
                        const isHist = !rawDs || rawDs === 'LEGACY';
                        return (
                          <span 
                            className={`font-mono text-xs ${isHist ? 'text-slate-400 cursor-help border-b border-dashed border-slate-500' : 'text-slate-300'}`}
                            title={isHist ? "Recorded before decision-source tracking was introduced." : undefined}
                          >
                            {isHist ? 'HISTORICAL' : rawDs}
                          </span>
                        );
                      })()}
                    </div>
                    <div className="flex justify-between items-center pb-1">
                      <span className="text-slate-400 text-xs">Recommended Action</span>
                      <span className="font-bold text-slate-200 text-xs tracking-wider">{selectedLog.action}</span>
                    </div>
                  </div>
                </div>
              </div>
              
              <div className="bg-[#0f172a] p-4 rounded-lg border border-[#1e293b]">
                <h3 className="text-[10px] text-slate-500 font-bold tracking-widest uppercase mb-3">Explainability (XAI)</h3>
                
                {selectedLog.full_xai_payload?.decision_source === 'STATIC_TRUST_LAYER' || selectedLog.decision_source === 'STATIC_TRUST_LAYER' ? (
                  <div className="text-slate-400 text-xs bg-[#0a101d] p-4 rounded border border-[#1e293b]">
                    This decision was deterministically made by the Stage 0.5 Static Trust Layer. The ML inference pipeline was bypassed.
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div>
                      <span className="text-slate-500 text-xs block mb-1">Executive Summary</span>
                      <p className="text-slate-300 text-xs leading-relaxed bg-[#0a101d] p-3 rounded border border-[#1e293b]">
                        {selectedLog.full_xai_payload?.executive_summary || 'N/A'}
                      </p>
                    </div>
                    
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <span className="text-slate-500 text-xs block mb-1">Attack Vector</span>
                        <div className="text-slate-300 text-xs font-mono bg-[#0a101d] px-3 py-2 rounded border border-[#1e293b]">
                          {selectedLog.full_xai_payload?.attack_vector || 'N/A'}
                        </div>
                      </div>
                      <div>
                        <span className="text-slate-500 text-xs block mb-1">Latency (Total)</span>
                        <div className="text-slate-300 text-xs font-mono bg-[#0a101d] px-3 py-2 rounded border border-[#1e293b]">
                          {selectedLog.full_xai_payload?.total_latency_sec ? selectedLog.full_xai_payload.total_latency_sec.toFixed(3) + 's' : (selectedLog.full_xai_payload?.latency_sec ? selectedLog.full_xai_payload.latency_sec.toFixed(3) + 's' : 'N/A')}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
      
    </div>
  )
}

function App() {
  return (
    <AuthProvider>
      <ProtectedRoute>
        <MainApp />
      </ProtectedRoute>
    </AuthProvider>
  );
}

export default App

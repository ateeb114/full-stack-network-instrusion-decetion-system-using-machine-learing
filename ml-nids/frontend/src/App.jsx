import React, { useState, useEffect } from 'react';
import { io } from 'socket.io-client';
import { Line } from 'react-chartjs-2';
import { ShieldAlert, ShieldCheck, Activity, Target, Cpu, Wifi, Globe, Server, Hash, ShieldBan } from 'lucide-react';
import {
  Chart as ChartJS, CategoryScale, LinearScale, PointElement, LineElement, Title, Tooltip, Legend, Filler
} from 'chart.js';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Title, Tooltip, Legend, Filler);

const socket = io('http://127.0.0.1:3000');

function App() {
  const [alerts, setAlerts] = useState([]);
  const [systemStatus, setSystemStatus] = useState('active'); 
  const [stats, setStats] = useState({ packets_scanned: 0, active_threats: 0, critical_threats: 0, model_confidence: '96.2%' });
  const [topAttackers, setTopAttackers] = useState([]);
  
  const [chartData, setChartData] = useState({
    labels: Array(15).fill(''),
    datasets: [{
      label: 'Intrusion Attempts',
      data: Array(15).fill(0),
      borderColor: '#f43f5e',
      backgroundColor: 'rgba(244, 63, 94, 0.2)',
      fill: true,
      tension: 0.4,
      borderWidth: 2,
      pointBackgroundColor: '#f43f5e',
      pointBorderColor: '#fff',
    }],
  });

  const fetchDashboardData = async () => {
      try {
          const [alertsRes, statsRes, attackersRes] = await Promise.all([
              fetch('http://127.0.0.1:3000/api/alerts'),
              fetch('http://127.0.0.1:3000/api/statistics'),
              fetch('http://127.0.0.1:3000/api/top-attackers')
          ]);
          
          const alertsData = await alertsRes.json();
          const statsData = await statsRes.json();
          const attackersData = await attackersRes.json();
          
          if (!alertsData.error) setAlerts(alertsData);
          if (!statsData.error) setStats(statsData);
          if (!attackersData.error) setTopAttackers(attackersData);
          if (alertsData.length > 0 && !alertsData.error) updateChart(alertsData);
      } catch (err) {
          console.error("Error fetching dashboard data:", err);
      }
  };

  useEffect(() => {
    fetchDashboardData();

    socket.on('new_alert', (newAlert) => {
      setSystemStatus('warning');
      setTimeout(() => setSystemStatus('active'), 3000);
      
      setAlerts(prev => {
          const updated = [newAlert, ...prev].slice(0, 50); // Keep last 50
          updateChart(updated);
          return updated;
      });
      // Fetch stats to update counters
      fetchDashboardData();
    });

    return () => socket.off('new_alert');
  }, []);

  const updateChart = (alertList) => {
    const counts = {};
    const reversed = [...alertList].reverse();
    reversed.forEach((alert) => {
      const time = new Date(alert.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      counts[time] = (counts[time] || 0) + 1;
    });

    const labels = Object.keys(counts).slice(-15);
    const data = Object.values(counts).slice(-15);

    setChartData(prev => ({
      ...prev,
      labels: labels,
      datasets: [{ ...prev.datasets[0], data: data }],
    }));
  };

  const chartOptions = {
    maintainAspectRatio: false,
    color: '#cbd5e1',
    scales: {
      x: { grid: { color: 'rgba(51, 65, 85, 0.4)' }, ticks: { color: '#94a3b8' } },
      y: { grid: { color: 'rgba(51, 65, 85, 0.4)' }, ticks: { color: '#94a3b8', stepSize: 1 } }
    },
    plugins: { legend: { display: false } },
    interaction: { mode: 'nearest', axis: 'x', intersect: false }
  };

  const getSeverityColors = (sev) => {
      switch(sev) {
          case 'Critical': return 'bg-rose-500/10 border-rose-500/50 text-rose-500';
          case 'High': return 'bg-orange-500/10 border-orange-500/50 text-orange-500';
          case 'Medium': return 'bg-amber-500/10 border-amber-500/50 text-amber-500';
          default: return 'bg-blue-500/10 border-blue-500/50 text-blue-500';
      }
  };

  return (
    <div className="min-h-screen bg-[#020617] text-slate-200 uppercase font-mono tracking-tight">
      {/* Navbar */}
      <nav className="bg-[#0f172a] border-b border-slate-800 px-6 py-4 flex justify-between items-center sticky top-0 z-50 shadow-[0_4px_20px_rgba(0,0,0,0.5)]">
        <div className="flex items-center gap-3">
          <ShieldBan className={`w-8 h-8 ${systemStatus === 'warning' ? 'text-rose-500 animate-pulse' : 'text-indigo-500'}`} />
          <h1 className="text-2xl font-black bg-gradient-to-r from-rose-400 to-rose-600 bg-clip-text text-transparent">NIDS-SOC </h1>
        </div>
        <div className="flex gap-6 text-xs text-slate-400 font-bold hidden sm:flex">
            <span className="flex items-center gap-2 px-3 py-1 bg-slate-900 rounded border border-slate-700">
               <span className="relative flex h-2 w-2">
                 <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                 <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
               </span> DB ONLINE
            </span>
            <span className="flex items-center gap-2 px-3 py-1 bg-slate-900 rounded border border-slate-700">
               <Cpu className="w-4 h-4 text-indigo-400" /> ML ENSEMBLE ACTIVE
            </span>
        </div>
      </nav>

      <main className="p-6 max-w-[1800px] mx-auto space-y-6">
        
        {/* Top Stats Array */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-[#0f172a] p-5 rounded-lg border-l-4 border-emerald-500 shadow-md">
                <p className="text-slate-500 text-xs font-bold mb-1">PACKETS INSPECTED</p>
                <div className="text-3xl font-black text-slate-100">{stats.packets_scanned.toLocaleString()}</div>
            </div>
            <div className="bg-[#0f172a] p-5 rounded-lg border-l-4 border-amber-500 shadow-md">
                <p className="text-slate-500 text-xs font-bold mb-1">TOTAL THREATS DETECTED</p>
                <div className="text-3xl font-black text-amber-400">{stats.active_threats.toLocaleString()}</div>
            </div>
            <div className={`bg-[#0f172a] p-5 rounded-lg border-l-4 border-rose-500 shadow-md transition-all ${systemStatus === 'warning' ? 'bg-rose-950/20' : ''}`}>
                <p className="text-slate-500 text-xs font-bold mb-1">CRITICAL INCIDENTS</p>
                <div className="text-3xl font-black text-rose-500 flex items-center gap-3">
                   {stats.critical_threats}
                   {systemStatus === 'warning' && <span className="text-[10px] bg-rose-500 text-white px-2 py-1 rounded animate-pulse">UNDER ATTACK</span>}
                </div>
            </div>
            <div className="bg-[#0f172a] p-5 rounded-lg border-l-4 border-indigo-500 shadow-md">
                <p className="text-slate-500 text-xs font-bold mb-1">SYSTEM STATE</p>
                <div className={`text-lg font-black mt-2 ${systemStatus === 'warning' ? 'text-rose-500' : 'text-indigo-400'}`}>
                    {systemStatus === 'warning' ? 'RESPONSE ENGAGED' : 'MONITORING'}
                </div>
            </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            
            {/* Left Column: Visuals & Top Attackers */}
            <div className="lg:col-span-2 space-y-6">
                
                {/* Traffic Graph */}
                <div className="bg-[#0f172a] p-5 rounded-lg border border-slate-800 shadow-lg">
                    <h2 className="text-sm font-bold text-slate-400 flex items-center gap-2 mb-4">
                        <Activity className="w-4 h-4 text-emerald-400" /> THREAT TIMELINE
                    </h2>
                    <div className="h-[280px]">
                        <Line data={chartData} options={chartOptions} />
                    </div>
                </div>

                {/* Top Attackers Quad */}
                <div className="bg-[#0f172a] p-5 rounded-lg border border-slate-800 shadow-lg">
                    <h2 className="text-sm font-bold text-slate-400 flex items-center gap-2 mb-4">
                        <Target className="w-4 h-4 text-rose-400" /> TOP MALICIOUS ACTORS
                    </h2>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        {topAttackers.length === 0 ? <p className="text-slate-600 text-xs">No active attackers.</p> : 
                            topAttackers.map((atk, idx) => (
                                <div key={idx} className="bg-slate-900 border border-slate-800 p-4 rounded flex justify-between items-center group hover:border-slate-600 transition-all">
                                    <div>
                                        <p className="text-lg font-bold text-red-400 flex items-center gap-2">
                                            <Globe className="w-4 h-4 opacity-50" /> {atk._id}
                                        </p>
                                        <p className="text-xs text-slate-500 mt-1">INCIDENTS: {atk.count}</p>
                                    </div>
                                    <div className="opacity-0 group-hover:opacity-100 transition-opacity">
                                        <button className="bg-rose-500/20 text-rose-400 text-[10px] px-2 py-1 rounded border border-rose-500/50 hover:bg-rose-500 hover:text-white transition-colors cursor-pointer">IP BLOCKED</button>
                                    </div>
                                </div>
                            ))
                        }
                    </div>
                </div>
            </div>

            {/* Right Column: Live Feed */}
            <div className="bg-[#0f172a] rounded-lg border border-slate-800 shadow-lg flex flex-col h-[610px]">
                <div className="p-5 border-b border-slate-800 flex justify-between items-center bg-[#151f38] rounded-t-lg">
                    <h2 className="text-sm font-bold text-slate-200 flex items-center gap-2">
                        <Server className="w-4 h-4 text-indigo-400" /> LIVE THREAT FEED
                    </h2>
                    <span className="text-[10px] bg-slate-800 border border-slate-700 px-2 py-1 rounded text-slate-400 animate-pulse">STREAMING</span>
                </div>
                
                <div className="flex-1 overflow-y-auto p-4 space-y-3 custom-scrollbar">
                    {alerts.length === 0 ? (
                        <div className="flex flex-col items-center justify-center h-full text-slate-600 space-y-2 relative">
                            <ShieldCheck className="w-16 h-16 opacity-20" />
                            <p className="text-sm">NETWORK SECURE</p>
                        </div>
                    ) : (
                        alerts.map((alert, idx) => (
                            <div key={idx} className={`p-4 rounded border flex flex-col gap-2 shadow-sm ${getSeverityColors(alert.severity)}`}>
                                <div className="flex justify-between items-start">
                                    <div className="flex flex-col gap-1">
                                        <span className="font-bold text-sm tracking-wide">{alert.threat_type || 'Unknown Anomaly'}</span>
                                        <span className="text-[10px] opacity-80 flex items-center gap-1">
                                            <Hash className="w-3 h-3" /> {new Date(alert.timestamp).toLocaleTimeString()}
                                        </span>
                                    </div>
                                    <span className={`text-[10px] px-1.5 py-0.5 border rounded opacity-90 ${
                                        alert.severity === 'Critical' ? 'border-rose-400 bg-rose-500/20 text-rose-400' : 
                                        alert.severity === 'High' ? 'border-orange-400 bg-orange-500/20 text-orange-400' : 
                                        'border-amber-400 bg-amber-500/20 text-amber-400'
                                    }`}>
                                        {alert.severity} SEV
                                    </span>
                                </div>
                                
                                <div className="grid grid-cols-2 gap-2 mt-2 bg-black/20 p-2 rounded text-[10px]">
                                    <div>
                                        <span className="text-slate-500 block mb-0.5 text-[9px]">SOURCE IP</span>
                                        <span className="font-bold text-slate-300">{alert.src_ip}</span>
                                    </div>
                                    <div>
                                        <span className="text-slate-500 block mb-0.5 text-[9px]">DEST IP</span>
                                        <span className="font-bold text-slate-300">{alert.dst_ip}</span>
                                    </div>
                                </div>

                                <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-[10px]">
                                    <span className="opacity-90"><b className="opacity-50 font-normal">ML:</b> {alert.probability}%</span>
                                    <span className="opacity-90"><b className="opacity-50 font-normal">IF-ANOMALY:</b> {alert.anomaly_score}</span>
                                    {alert.ti_score > 0 && <span className="opacity-90 text-rose-300"><b className="opacity-50 font-normal text-rose-400">TI-RISK:</b> {alert.ti_score}</span>}
                                </div>
                                {alert.action_taken && (
                                     <div className={`mt-2 text-[10px] border-t border-white/10 pt-2 font-bold ${alert.action_taken.includes('Block') ? 'text-rose-400' : 'text-amber-400'}`}>
                                        ACTION: {alert.action_taken}
                                    </div>
                                )}
                            </div>
                        ))
                    )}
                </div>
            </div>

        </div>
      </main>
    </div>
  );
}

export default App;

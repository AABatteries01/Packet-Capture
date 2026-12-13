
import { useState } from 'react'
import {
  Activity,
  Database,
  Globe,
  Layers,
  Upload,
  FileUp,
  CheckCircle,
  AlertCircle,
  Loader2,
} from 'lucide-react'

import Sidebar from '../components/Sidebar'
import Navbar from '../components/Navbar'
import StatCard from '../components/StatCard'
import TrafficChart from '../components/TrafficChart'

const Dashboard = () => {
  const [file, setFile] = useState(null)
  const [results, setResults] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [filename, setFilename] = useState('')

  const handleUpload = async () => {
    if (!file) {
      setError('Please select a PCAP or PCAPNG file first.')
      return
    }

    setLoading(true)
    setError('')
    setResults(null)

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await fetch('http://127.0.0.1:8000/api/analyse', {
        method: 'POST',
        body: formData,
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Failed to analyse capture.')
      }

      if (!data.results) {
        throw new Error('The backend returned no analysis results.')
      }

      setResults(data.results)
      setFilename(data.filename)
    } catch (err) {
      setError(err.message || 'Could not connect to the backend.')
    } finally {
      setLoading(false)
    }
  }

  const formatBytes = (bytes = 0) => {
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`
    if (bytes < 1024 * 1024 * 1024) {
      return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
    }
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
  }

  const chartData = results?.packets
    ? results.packets.reduce((groups, packet) => {
        const time = packet.timestamp
          ? new Date(packet.timestamp).toLocaleTimeString()
          : 'Unknown'

        const lastGroup = groups[groups.length - 1]

        if (lastGroup && lastGroup.time === time) {
          lastGroup.packets += 1
        } else {
          groups.push({ time, packets: 1 })
        }

        return groups
      }, []).slice(0, 30)
    : []

  return (
    <div className="min-h-screen bg-[#080d18] flex text-slate-200">
      <Sidebar />

      <main className="flex-1 min-w-0">
        <Navbar />

        <div className="p-8 space-y-8">
          <section>
            <div className="flex items-center justify-between mb-6">
              <div>
                <h1 className="text-2xl font-bold text-white">
                  Network Dashboard
                </h1>
                <p className="text-slate-400 text-sm mt-1">
                  Analyse and monitor your captured network traffic.
                </p>
              </div>

              <div className="flex items-center gap-2 text-emerald-400 text-sm">
                <span className="w-2 h-2 rounded-full bg-emerald-400" />
                Backend ready
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
              <StatCard
                title="Total Packets"
                value={results ? results.total_packets.toLocaleString() : '—'}
                subtitle="Packets captured"
                icon={Activity}
              />

              <StatCard
                title="Total Traffic"
                value={results ? formatBytes(results.total_bytes) : '—'}
                subtitle="Total packet size"
                icon={Database}
              />

              <StatCard
                title="Websites"
                value={results ? Object.keys(results.website_counts || {}).length : '—'}
                subtitle="Websites identified"
                icon={Globe}
              />

              <StatCard
                title="Protocols"
                value={results ? Object.keys(results.protocol_counts || {}).length : '—'}
                subtitle="Protocols detected"
                icon={Layers}
              />
            </div>
          </section>

          <section className="bg-[#111c30] border border-slate-800 rounded-2xl p-6">
            <div className="flex items-center gap-3 mb-5">
              <div className="p-3 rounded-xl bg-cyan-500/10 text-cyan-400">
                <Upload size={22} />
              </div>
              <div>
                <h2 className="text-white font-semibold">Upload Capture File</h2>
                <p className="text-slate-500 text-sm">
                  Upload a .pcap or .pcapng file for analysis.
                </p>
              </div>
            </div>

            <label className="border-2 border-dashed border-slate-700 hover:border-cyan-500 rounded-xl p-8 flex flex-col items-center justify-center cursor-pointer transition">
              <FileUp size={32} className="text-cyan-400 mb-3" />

              <span className="text-white font-medium">
                {file ? file.name : 'Choose a capture file'}
              </span>

              <span className="text-slate-500 text-sm mt-2">
                PCAP and PCAPNG formats
              </span>

              <input
                type="file"
                accept=".pcap,.pcapng"
                className="hidden"
                onChange={(event) => {
                  setFile(event.target.files?.[0] || null)
                  setError('')
                }}
              />
            </label>

            <button
              onClick={handleUpload}
              disabled={loading || !file}
              className="mt-5 w-full sm:w-auto px-6 py-3 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 font-semibold flex items-center justify-center gap-2 transition"
            >
              {loading ? (
                <>
                  <Loader2 size={18} className="animate-spin" />
                  Analysing...
                </>
              ) : (
                <>
                  <Activity size={18} />
                  Analyse Capture
                </>
              )}
            </button>

            {error && (
              <div className="mt-4 flex items-center gap-2 text-red-400 text-sm">
                <AlertCircle size={18} />
                {error}
              </div>
            )}

            {results && (
              <div className="mt-4 flex items-center gap-2 text-emerald-400 text-sm">
                <CheckCircle size={18} />
                Successfully analysed {filename}
              </div>
            )}
          </section>

          <section>
            <TrafficChart data={chartData} />
          </section>

          {results && (
            <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-[#111c30] border border-slate-800 rounded-2xl p-6">
                <h2 className="text-white font-semibold mb-5">
                  Protocol Distribution
                </h2>

                <div className="space-y-4">
                  {Object.entries(results.protocol_counts || {}).map(
                    ([protocol, count]) => (
                      <div key={protocol}>
                        <div className="flex justify-between text-sm mb-2">
                          <span className="text-slate-300">{protocol}</span>
                          <span className="text-cyan-400">{count}</span>
                        </div>
                        <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className="h-full bg-cyan-400 rounded-full"
                            style={{
                              width: `${results.total_packets
                                ? (count / results.total_packets) * 100
                                : 0}%`,
                            }}
                          />
                        </div>
                      </div>
                    )
                  )}
                </div>
              </div>

              <div className="bg-[#111c30] border border-slate-800 rounded-2xl p-6">
                <h2 className="text-white font-semibold mb-5">
                  Top Websites
                </h2>

                <div className="space-y-3">
                  {Object.entries(results.website_counts || {})
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 8)
                    .map(([website, count]) => (
                      <div
                        key={website}
                        className="flex justify-between items-center border-b border-slate-800 pb-3"
                      >
                        <span className="text-slate-300 text-sm truncate mr-4">
                          {website}
                        </span>
                        <span className="text-cyan-400 text-sm">
                          {count} packets
                        </span>
                      </div>
                    ))}
                </div>
              </div>
            </section>
          )}
        </div>
      </main>
    </div>
  )
}

export default Dashboard

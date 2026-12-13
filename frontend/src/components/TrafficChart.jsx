
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts'

const TrafficChart = ({ data = [] }) => {
  return (
    <div className="bg-[#111c30] border border-slate-800 rounded-2xl p-6">
      <div className="mb-6">
        <h3 className="text-white font-semibold">Packet Distribution</h3>
        <p className="text-slate-500 text-sm">
          Packet volume across the captured traffic
        </p>
      </div>

      {data.length > 0 ? (
        <ResponsiveContainer width="100%" height={280}>
          <AreaChart data={data}>
            <defs>
              <linearGradient id="packetGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.4} />
                <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
              </linearGradient>
            </defs>

            <CartesianGrid stroke="#263449" strokeDasharray="3 3" />
            <XAxis dataKey="time" stroke="#64748b" />
            <YAxis stroke="#64748b" />
            <Tooltip
              contentStyle={{
                backgroundColor: '#0d1424',
                border: '1px solid #334155',
                borderRadius: '10px',
                color: '#fff',
              }}
            />
            <Area
              type="monotone"
              dataKey="packets"
              stroke="#22d3ee"
              fill="url(#packetGradient)"
              strokeWidth={2}
            />
          </AreaChart>
        </ResponsiveContainer>
      ) : (
        <div className="h-[280px] flex items-center justify-center text-slate-500 text-sm">
          Upload a capture file to view packet distribution.
        </div>
      )}
    </div>
  )
}

export default TrafficChart

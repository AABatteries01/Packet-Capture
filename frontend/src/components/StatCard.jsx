
const StatCard = ({ title, value, subtitle, icon: Icon }) => {
  return (
    <div className="bg-[#111c30] border border-slate-800 rounded-2xl p-5">
      <div className="flex items-center justify-between mb-5">
        <p className="text-slate-400 text-sm">{title}</p>
        <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400">
          <Icon size={20} />
        </div>
      </div>

      <h3 className="text-white text-2xl font-bold">{value}</h3>
      <p className="text-slate-500 text-xs mt-2">{subtitle}</p>
    </div>
  )
}

export default StatCard

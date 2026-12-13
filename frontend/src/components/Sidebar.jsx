
import {
  LayoutDashboard,
  Activity,
  Globe,
  Network,
  Settings,
  ShieldCheck,
} from 'lucide-react'

const Sidebar = () => {
  const menuItems = [
    { name: 'Dashboard', icon: LayoutDashboard },
    { name: 'Traffic Analysis', icon: Activity },
    { name: 'Websites', icon: Globe },
    { name: 'Network Devices', icon: Network },
  ]

  return (
    <aside className="w-64 min-h-screen bg-[#0d1424] border-r border-slate-800 p-6 flex flex-col">
      <div className="flex items-center gap-3 mb-12">
        <div className="bg-cyan-500/10 p-3 rounded-xl">
          <ShieldCheck className="text-cyan-400" size={25} />
        </div>
        <div>
          <h1 className="text-white font-bold text-lg">NETSCOPE</h1>
          <p className="text-slate-500 text-xs">NETWORK ANALYSER</p>
        </div>
      </div>

      <p className="text-slate-500 text-xs uppercase tracking-widest mb-4">
        Workspace
      </p>

      <nav className="space-y-2">
        {menuItems.map((item) => {
          const Icon = item.icon

          return (
            <button
              key={item.name}
              className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm transition ${
                item.name === 'Dashboard'
                  ? 'bg-cyan-500/10 text-cyan-400'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-white'
              }`}
            >
              <Icon size={18} />
              {item.name}
            </button>
          )
        })}
      </nav>

      <div className="mt-auto pt-8">
        <button className="flex items-center gap-3 text-slate-400 hover:text-white text-sm px-4 py-3">
          <Settings size={18} />
          Settings
        </button>
        <p className="text-slate-600 text-xs mt-6">
          NETSCOPE v1.0
        </p>
      </div>
    </aside>
  )
}

export default Sidebar

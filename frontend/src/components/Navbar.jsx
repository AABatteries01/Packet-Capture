
import { Bell, Search } from 'lucide-react'

const Navbar = () => {
  return (
    <header className="h-20 border-b border-slate-800 bg-[#0b1120] flex items-center justify-between px-8">
      <div>
        <h2 className="text-white text-xl font-semibold">Network Overview</h2>
        <p className="text-slate-500 text-sm">
          Monitor and analyse captured network traffic
        </p>
      </div>

      <div className="flex items-center gap-5">
        <button className="text-slate-400 hover:text-cyan-400">
          <Search size={20} />
        </button>

        <button className="relative text-slate-400 hover:text-cyan-400">
          <Bell size={20} />
          <span className="absolute -top-1 -right-1 w-2 h-2 bg-cyan-400 rounded-full" />
        </button>

        <div className="w-9 h-9 rounded-full bg-cyan-500/20 border border-cyan-500/30 flex items-center justify-center text-cyan-400 font-semibold">
          N
        </div>
      </div>
    </header>
  )
}

export default Navbar


import { app, BrowserWindow, dialog } from 'electron'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const isDev = !app.isPackaged
let backendProcess = null

function startBackend() {
  const backendPath = isDev
    ? path.join(__dirname, '../backend/NETSCOPE-Backend.exe')
    : path.join(process.resourcesPath, 'backend', 'NETSCOPE-Backend.exe')

  backendProcess = spawn(backendPath, [], {
    windowsHide: true,
    stdio: 'ignore',
  })

  backendProcess.on('error', (error) => {
    console.error('Backend failed to start:', error)
  })

  backendProcess.on('exit', (code) => {
    console.log('Backend exited with code:', code)
    backendProcess = null
  })
}

async function waitForBackend() {
  const timeout = Date.now() + 30000

  while (Date.now() < timeout) {
    if (!backendProcess || backendProcess.exitCode !== null) {
      throw new Error('The backend process stopped unexpectedly.')
    }

    try {
      const response = await fetch('http://127.0.0.1:8000/docs', {
        signal: AbortSignal.timeout(1000),
      })

      if (response.ok) return
    } catch {
      // Backend is not ready yet. Try again.
    }

    await new Promise(resolve => setTimeout(resolve, 500))
  }

  throw new Error('The backend did not become ready within 30 seconds.')
}

function stopBackend() {
  if (backendProcess) {
    backendProcess.kill()
    backendProcess = null
  }
}

function createWindow() {
  const mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1000,
    minHeight: 650,
    backgroundColor: '#080d18',
    title: 'NETSCOPE - Network Analyser',
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
    },
  })

  if (isDev) {
    mainWindow.loadURL('http://localhost:5173')
  } else {
    mainWindow.loadFile(
      path.join(__dirname, '../dist/index.html')
    )
  }
}

app.whenReady().then(async () => {
  try {
    startBackend()
    await waitForBackend()
    createWindow()
  } catch (error) {
    dialog.showErrorBox(
      'NETSCOPE Startup Error',
      error.message
    )
    stopBackend()
    app.quit()
  }

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow()
    }
  })
})

app.on('before-quit', () => {
  stopBackend()
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit()
  }
})

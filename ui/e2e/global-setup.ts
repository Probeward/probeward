import { start, startRig, stop } from './harness'

/** Starts the receiver, the targets and both servers; the returned function tears them down. */
export default async function globalSetup(): Promise<() => Promise<void>> {
  const rig = await startRig()
  try {
    const state = await start(rig)
    console.log(
      `e2e servers: static ${state.servers.static.baseURL}, runtime ${state.servers.runtime.baseURL}`,
    )
  } catch (e) {
    await rig.close()
    throw e
  }
  return async () => {
    stop()
    await rig.close()
  }
}

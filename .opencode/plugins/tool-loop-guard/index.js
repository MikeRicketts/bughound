// Stops an agent from burning paid requests by repeating itself.
import { LoopGuard, StoppedError } from "./guard.js"

export default {
  id: "tool-loop-guard",
  async setup(ctx) {
    const guard = new LoopGuard(ctx.options)

    // Only a real user prompt clears a stop. Background-job notices do not.
    await ctx.session.hook("prompt", (event) => guard.reset(event.sessionID))

    // Runs before every paid model request in the agent loop.
    await ctx.session.hook("context", async (event) => {
      const stop = guard.beforeRequest(event.sessionID, JSON.stringify(event.messages ?? []).length / 4)
      if (!stop) return
      await ctx.session.interrupt({ sessionID: event.sessionID, resume: false })
      throw new StoppedError(stop)
    })

    await ctx.tool.hook("execute.before", async (event) => {
      const verdict = guard.beforeTool(event.sessionID, event.tool, event.input)
      if (!verdict) return
      if (verdict.stop) await ctx.session.interrupt({ sessionID: event.sessionID, resume: false })
      throw new StoppedError(verdict.message)
    })
  },
}

export class StoppedError extends Error {
  constructor(message) {
    super(message)
    this.name = "ToolLoopGuard"
  }
}

const DEFAULTS = {
  repeats: 3, // identical calls allowed among the recent calls
  window: 20, // how many recent calls are compared
  blocks: 3, // blocked calls before the session is stopped
  requests: 300, // model requests allowed per user prompt
  tokens: 40_000_000, // estimated tokens sent per user prompt; long chats reach this first
}
const EDIT_TOOLS = new Set(["edit", "write", "patch", "apply_patch", "multiedit"])

// Ignore details that change between polls, such as "tail -n 8" and "tail -n 12".
function fingerprint(tool, input) {
  if (tool === "shell" || tool === "bash") {
    const command = String(input?.command ?? "")
      .replace(/\b(tail|head)\s+(-n\s*|--lines[= ]|-)\d+/g, "$1 -n N")
      .replace(/\bsleep\s+[\d.]+[smh]?/g, "sleep N")
      .replace(/\s+/g, " ")
      .trim()
    return `shell ${input?.workdir ?? ""} ${command}`
  }
  return `${tool} ${JSON.stringify(input ?? null)}`
}

export class LoopGuard {
  #sessions = new Map()
  #limits

  constructor(options = {}) {
    this.#limits = { ...DEFAULTS }
    for (const key of Object.keys(DEFAULTS)) {
      if (Number.isSafeInteger(options?.[key]) && options[key] > 0) this.#limits[key] = options[key]
    }
  }

  #state(sessionID) {
    let state = this.#sessions.get(sessionID)
    if (!state) {
      state = { recent: [], blocked: 0, requests: 0, tokens: 0, stop: undefined }
      this.#sessions.set(sessionID, state)
    }
    return state
  }

  reset(sessionID) {
    this.#sessions.delete(sessionID)
  }

  beforeRequest(sessionID, tokens = 0) {
    const state = this.#state(sessionID)
    if (state.stop) return state.stop
    state.requests += 1
    state.tokens += tokens
    if (state.requests > this.#limits.requests) {
      state.stop = `TOOL LOOP GUARD: stopped after ${this.#limits.requests} model requests on one prompt. Send a new prompt to continue.`
    } else if (state.tokens > this.#limits.tokens) {
      state.stop = "TOOL LOOP GUARD: stopped because this prompt has sent too much text to the model. Run /compact or start a new chat, then continue."
    }
    return state.stop
  }

  beforeTool(sessionID, tool, input) {
    const state = this.#state(sessionID)
    if (state.stop) return { message: state.stop, stop: false }
    // Rerunning a test after changing a file is normal work, not a loop.
    if (EDIT_TOOLS.has(tool)) {
      const key = fingerprint(tool, input)
      state.recent = state.recent.filter((item) => item === key)
    }
    const key = fingerprint(tool, input)
    const seen = state.recent.filter((item) => item === key).length
    state.recent.push(key)
    if (state.recent.length > this.#limits.window) state.recent.shift()
    if (seen < this.#limits.repeats) return undefined

    state.blocked += 1
    if (state.blocked >= this.#limits.blocks) {
      state.stop = `TOOL LOOP GUARD: stopped because the same ${tool} call kept repeating. Send a new prompt to continue.`
      return { message: state.stop, stop: true }
    }
    return {
      message:
        `TOOL LOOP GUARD: not run, because this same ${tool} call already ran ${seen} times. ` +
        "If you are waiting for a background job, end your turn now; you will be notified when it finishes. " +
        "Repeating blocked calls will stop this session.",
      stop: false,
    }
  }
}

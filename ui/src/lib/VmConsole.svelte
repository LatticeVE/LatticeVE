<script lang="ts">
  import type RFB from '@novnc/novnc';
  import type { Terminal } from '@xterm/xterm';
  import { Collapsible } from 'bits-ui';
  import {
    Clipboard, Copy, Eraser, ExternalLink, Keyboard, LoaderCircle, Maximize, Minimize,
    MonitorOff, RefreshCw, Scan, Send, Terminal as TerminalIcon, X
  } from '@lucide/svelte';
  import { socketURL } from './consoleClient';
  import type { ConsoleClient } from './consoleClient';

  let { vmID, projectID, name, unavailable, consoleClient, standalone = false }: {
    vmID: string; projectID: string; name: string; unavailable: string;
    consoleClient: ConsoleClient; standalone?: boolean;
  } = $props();

  const uid = $props.id();
  const feedbackID = `${uid}-feedback`;
  let root: HTMLElement;
  let viewport: HTMLDivElement;
  let rfb = $state.raw<RFB>();
  let terminal = $state.raw<Terminal>();
  let activeChannel = $state.raw<WebSocket>();
  let protocol = $state<'vnc' | 'serial'>('vnc');
  let status = $state<'Connecting' | 'Connected' | 'Disconnected' | 'Error'>('Disconnected');
  let reason = $state('');
  let retry = $state(0);
  let fit = $state(true);
  let fullscreen = $state(false);
  let clipboard = $state(false);
  let incoming = $state('');
  let outgoing = $state('');
  let notice = $state('');
  const connected = $derived(!unavailable && status === 'Connected');
  const href = $derived(`?projectID=${encodeURIComponent(projectID)}#/vms/${encodeURIComponent(vmID)}/console`);

  $effect(() => {
    // Reconnect always obtains a fresh, single-use ticket. Inventory refreshes
    // that leave the VM identity and availability unchanged must not reconnect.
    retry;
    const client = consoleClient;
    const id = vmID;
    const project = projectID;
    const target = viewport;
    status = 'Disconnected';
    reason = '';
    incoming = outgoing = notice = '';
    clipboard = false;
    rfb = undefined;
    terminal = undefined;
    activeChannel = undefined;
    if (unavailable) return;

    const request = new AbortController();
    let session: RFB | undefined;
    let term: Terminal | undefined;
    let resizeObserver: ResizeObserver | undefined;
    let channel: WebSocket | undefined;
    let closeCode: number | undefined;
    status = 'Connecting';
    const timeout = window.setTimeout(() => fail('Console connection timed out.'), 20000);

    function end() {
      clearTimeout(timeout);
      request.abort();
      resizeObserver?.disconnect();
      resizeObserver = undefined;
      if (term) term.dispose();
      term = undefined;
      terminal = undefined;
      if (session) session.disconnect();
      else channel?.close();
      session = undefined;
      channel = undefined;
      activeChannel = undefined;
      rfb = undefined;
    }
    function fail(detail: string) {
      if (request.signal.aborted) return;
      status = 'Error';
      reason = detail;
      end();
    }
    function handleClose(clean: boolean) {
      if (request.signal.aborted) return;
      clearTimeout(timeout);
      const normal = clean && (closeCode === 1000 || closeCode === 1001);
      status = normal ? 'Disconnected' : 'Error';
      if (closeCode === 1008) reason = 'Console access was revoked or the ticket was rejected.';
      else if (closeCode === 1011) reason = 'The proxy lost its connection to the guest console.';
      else reason = normal ? 'The console session ended.' : 'The proxy closed the connection unexpectedly.';
      rfb = undefined;
      session = undefined;
      channel = undefined;
      activeChannel = undefined;
    }
    async function start(provider: ConsoleClient) {
      const ticket = await provider.ticket(project, id, request.signal);
      if (request.signal.aborted) return;
      protocol = ticket.protocol === 'serial' ? 'serial' : 'vnc';

      if (protocol === 'serial') {
        const [{ Terminal: XTerm }, { FitAddon }] = await Promise.all([
          import('@xterm/xterm'),
          import('@xterm/addon-fit'),
          import('@xterm/xterm/css/xterm.css')
        ]);
        if (request.signal.aborted) return;
        target.innerHTML = '';
        term = new XTerm({
          cursorBlink: true,
          convertEol: false,
          scrollback: 5000,
          fontFamily: "'JetBrains Mono Variable', ui-monospace, monospace",
          fontSize: 13,
          theme: { background: '#090b0f', foreground: '#e7ebf4', cursor: '#93adff' }
        });
        const fitAddon = new FitAddon();
        term.loadAddon(fitAddon);
        term.open(target);
        fitAddon.fit();
        terminal = term;
        resizeObserver = new ResizeObserver(() => fitAddon.fit());
        resizeObserver.observe(target);

        channel = new WebSocket(socketURL(ticket, project, id), 'binary');
        channel.binaryType = 'arraybuffer';
        activeChannel = channel;
        channel.addEventListener('open', () => {
          if (request.signal.aborted) return;
          clearTimeout(timeout);
          status = 'Connected';
          fitAddon.fit();
          term?.focus();
        });
        channel.addEventListener('message', event => {
          if (request.signal.aborted || !term) return;
          if (event.data instanceof ArrayBuffer) {
            term.write(new Uint8Array(event.data));
          }
        });
        channel.addEventListener('close', event => {
          closeCode = event.code;
          handleClose(event.wasClean);
        }, { once: true });
        const encoder = new TextEncoder();
        term.onData(data => {
          if (channel && channel.readyState === WebSocket.OPEN) {
            channel.send(encoder.encode(data));
          }
        });
        return;
      }

      // 1.7 exports core/rfb.js via its package root; the module needs a DOM.
      const { default: Rfb } = await import('@novnc/novnc');
      if (request.signal.aborted) return;
      // noVNC reports server-initiated closes as clean even for policy and
      // upstream failures. Capture the code before handing it the channel.
      channel = new WebSocket(socketURL(ticket, project, id), 'binary');
      activeChannel = channel;
      channel.addEventListener('close', event => { closeCode = event.code; }, { once: true });
      session = new Rfb(target, channel);
      session.background = '#090b0f';
      rfb = session;
      session.addEventListener('connect', () => {
        if (request.signal.aborted) return;
        clearTimeout(timeout);
        status = 'Connected';
      });
      session.addEventListener('disconnect', ({ detail }) => {
        handleClose(detail.clean);
      });
      session.addEventListener('clipboard', ({ detail }) => {
        if (!request.signal.aborted) { incoming = detail.text; notice = ''; }
      });
      session.addEventListener('securityfailure', () => fail('The console rejected the connection.'));
      session.addEventListener('credentialsrequired', () => fail('The proxy requested additional VNC credentials.'));
      session.addEventListener('serververification', () => fail('The proxy could not verify the guest server.'));
    }
    void start(client).catch(error => {
      // Never expose a WebSocket constructor exception containing a ticket URL.
      fail(error instanceof Error && !(error instanceof DOMException) && !(error instanceof TypeError)
        ? error.message : 'Unable to open the console. Check the controller connection.');
    });
    return end;
  });

  $effect(() => {
    if (!rfb) return;
    rfb.scaleViewport = fit;
    rfb.clipViewport = !fit;
  });

  async function toggleFullscreen() {
    notice = '';
    try {
      if (document.fullscreenElement === root) await document.exitFullscreen();
      else await root.requestFullscreen();
    } catch { notice = 'Fullscreen is not available in this browser context.'; }
  }
  async function copy() {
    try { await navigator.clipboard.writeText(incoming); notice = 'Copied guest text.'; }
    catch { notice = 'Copy unavailable. Select the guest text and copy it manually.'; }
  }
  function send() {
    if (!connected || !outgoing) return;
    if (protocol === 'serial' && activeChannel?.readyState === WebSocket.OPEN) {
      activeChannel.send(new TextEncoder().encode(outgoing));
      outgoing = '';
      notice = 'Sent text to serial console.';
      return;
    }
    if (!rfb) return;
    rfb.clipboardPasteFrom(outgoing);
    outgoing = '';
    notice = 'Sent to guest clipboard.';
  }
  function sendEnter() {
    if (!connected || protocol !== 'serial' || activeChannel?.readyState !== WebSocket.OPEN) return;
    activeChannel.send(new Uint8Array([13]));
    terminal?.focus();
  }
</script>

<svelte:document onfullscreenchange={() => fullscreen = document.fullscreenElement === root}/>
<section bind:this={root} class={['console', { standalone }]} aria-label={`Console for ${name}`}>
  <Collapsible.Root bind:open={clipboard} class="flex flex-col min-h-0 h-full">
    <div class="controls">
      {#if standalone}<strong title={name} class="console-name line-clamp-2">{name}</strong>{/if}
      <span class="connection" role="status" data-status={unavailable ? 'Unavailable' : status}>
        {#if !unavailable && status === 'Connecting'}<LoaderCircle class="animate-spin" size={13}/>{:else}<span class="dot"></span>{/if}{unavailable ? 'Unavailable' : status}
      </span>
      <span class="proto-pill">{protocol === 'serial' ? 'Serial' : 'VNC'}</span>
      <button type="button" class="tool" title="Request a new console ticket" disabled={!!unavailable || status === 'Connecting'}
        aria-describedby={unavailable || status === 'Connecting' ? feedbackID : undefined} onclick={() => retry++}><RefreshCw size={14}/>Reconnect</button>
      {#if protocol === 'serial'}
        <button type="button" class="tool guest-keys" disabled={!connected} onclick={sendEnter}><TerminalIcon size={15}/>Send Enter</button>
        <button type="button" class="tool" disabled={!connected} onclick={() => terminal?.clear()}><Eraser size={15}/>Clear</button>
      {:else}
        <button type="button" class="tool guest-keys" disabled={!connected} aria-label="Send Ctrl+Alt+Del"
          aria-describedby={connected ? undefined : feedbackID} onclick={() => rfb?.sendCtrlAltDel()}><Keyboard size={16}/>Ctrl+Alt+Del</button>
        <button type="button" class="tool" aria-label="Scale to fit" aria-pressed={fit} onclick={() => fit = !fit} title={fit ? 'Switch to 1:1 clip' : 'Scale to fit'}><Scan size={15}/>{fit ? 'Scale to Fit' : '1:1 Clip'}</button>
      {/if}
      <Collapsible.Trigger class="tool" title="Clipboard" aria-label="Clipboard"><Clipboard size={16}/></Collapsible.Trigger>
      <button type="button" class="tool" title={fullscreen ? 'Exit fullscreen' : 'Fullscreen'} aria-label={fullscreen ? 'Exit fullscreen' : 'Fullscreen'} onclick={toggleFullscreen}>
        {#if fullscreen}<Minimize size={16}/>{:else}<Maximize size={16}/>{/if}
      </button>
      {#if !standalone}
        <a class="tool" {href} target="_blank" rel="noopener noreferrer" aria-label="Open in new window" title="Open in new window"><ExternalLink size={16}/></a>
      {/if}
    </div>
    <div class="screen">
      <div class="viewport" bind:this={viewport}></div>
      {#if !connected}
        <div class="empty">
          {#if !unavailable && status === 'Connecting'}<LoaderCircle class="animate-spin" size={28}/>{:else}<MonitorOff size={30}/>{/if}
          <h2>{unavailable ? 'Console unavailable' : status === 'Error' ? 'Connection failed' : status === 'Connecting' ? 'Connecting to guest' : 'Console disconnected'}</h2>
          <p id={feedbackID}>{unavailable || reason || (status === 'Connecting' ? 'Waiting for the guest console.' : 'Reconnect to open a console session.')}</p>
        </div>
      {/if}
      <Collapsible.Content class="clipboard-drawer">
        <div class="row"><h2>Clipboard</h2><span class="spacer"></span><button type="button" class="tool" aria-label="Close clipboard" onclick={() => clipboard = false}><X size={16}/></button></div>
        <label>Send to guest<textarea rows="4" bind:value={outgoing} spellcheck="false" placeholder="Paste text here"></textarea></label>
        <button type="button" class="tool" disabled={!connected || !outgoing} onclick={send}><Send size={14}/>Send text</button>
        {#if protocol === 'vnc'}
          <label>From guest<textarea rows="4" readonly value={incoming} placeholder="No text received"></textarea></label>
          <button type="button" class="tool" disabled={!incoming} onclick={copy}><Copy size={14}/>Copy text</button>
        {/if}
      </Collapsible.Content>
    </div>
    {#if notice}<p class="notice" role="status">{notice}<button type="button" class="tool" aria-label="Dismiss" onclick={() => notice = ''}><X size={13}/></button></p>{/if}
  </Collapsible.Root>
</section>

<style>
  .console{container:vm-console / inline-size;height:100%;min-height:0;color-scheme:dark;background:#090b0f;color:#e7ebf4;overflow:auto;border:1px solid #303641;border-radius:9px}
  .console:fullscreen,.standalone{width:100%;height:100dvh;border:0;border-radius:0}
  .controls,.notice{flex:none;background:#171a21;padding:8px 10px;display:flex;gap:6px;align-items:center;flex-wrap:wrap;border-bottom:1px solid #303641;font-size:12px}
  .console-name{max-width:min(15rem,100%);overflow-wrap:anywhere}
  .connection,.proto-pill,.console :global(.tool){display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:6px 8px;border-radius:6px;font-size:12px;font-weight:500;white-space:nowrap;flex:none}
  .connection,.proto-pill{color:#aab4c6;background:color-mix(in srgb,currentColor 9%,transparent);padding:4px 8px}
  .connection[data-status=Connected]{color:#49d5a3}.connection[data-status=Connecting]{color:#93adff}.connection[data-status=Error]{color:#ff7b81}
  .console :global(.tool){color:#d5dbe7;border:1px solid #343a46;min-width:34px;min-height:34px;background:#20242c}
  .console :global(.tool:hover:not(:disabled)),.console :global(.tool[aria-expanded=true]){background:#2c3340;color:white}
  .console :global(.tool:focus-visible){outline-color:#93adff}
  .console :global(.tool:disabled){opacity:.48}
  .screen{position:relative;flex:1;min-height:10rem;overflow:hidden}
  .viewport,.empty{position:absolute;inset:0}
  .viewport{padding:4px}
  .empty{display:grid;align-content:safe center;justify-items:center;text-align:center;gap:8px;background:#090b0f;padding:18px;color:#9da8bc;overflow:auto}
  .empty h2{margin-top:6px;color:#e7ebf4}.empty p{max-width:41ch;line-height:1.6;overflow-wrap:anywhere}
  .screen :global(.clipboard-drawer){position:absolute;inset:0 0 0 auto;width:min(340px,100%);padding:15px;background:#15181e;border-left:1px solid #303641;overflow:auto}
  label{display:grid;gap:6px;margin:16px 0 8px;font-size:12px}
  textarea{display:block;width:100%;resize:vertical;padding:9px;border:1px solid #343a46;border-radius:6px;background:#090b0f;color:#e7ebf4;font-family:var(--mono)}
  .notice{justify-content:space-between;color:#c7cbd5;overflow-wrap:anywhere}
  @container vm-console (min-width: 42rem) {
    .guest-keys{margin-inline-start:auto}
  }
  @container vm-console (max-width: 26rem) {
    .console-name{flex-basis:100%;max-width:100%}
  }
  @media (any-pointer: coarse) {
    .console :global(.tool){min-width:44px;min-height:44px}
  }
</style>

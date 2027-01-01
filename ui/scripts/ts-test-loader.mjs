import { existsSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const lucideStub = `export default new Proxy({}, { get: () => () => null });
export const Activity = () => null, Archive = () => null, ArrowLeftRight = () => null, Bell = () => null, Boxes = () => null,
  Building2 = () => null, Cable = () => null, Camera = () => null, CircuitBoard = () => null,
  Cloud = () => null, Disc = () => null, Disc3 = () => null, FolderKanban = () => null,
  Gauge = () => null, GitBranch = () => null, Globe = () => null, HardDrive = () => null,
  History = () => null, KeyRound = () => null, KeySquare = () => null, Layers3 = () => null,
  Lock = () => null, Mail = () => null, MapPin = () => null, Monitor = () => null,
  Network = () => null, Router = () => null, Scale = () => null, Scaling = () => null,
  ScrollText = () => null, Server = () => null, Share2 = () => null, Shield = () => null,
  ShieldCheck = () => null, SlidersHorizontal = () => null, Split = () => null, Tags = () => null,
  Users = () => null;
`;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === '@lucide/svelte') {
      return { url: 'lucide-stub://icons', shortCircuit: true };
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && !/\.[a-z]+$/i.test(specifier) && context.parentURL?.startsWith('file:')) {
      const candidate = new URL(`${specifier}.ts`, context.parentURL);
      if (existsSync(fileURLToPath(candidate))) {
        return { url: pathToFileURL(fileURLToPath(candidate)).href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === 'lucide-stub://icons') {
      return { format: 'module', source: lucideStub, shortCircuit: true };
    }
    return nextLoad(url, context);
  }
});

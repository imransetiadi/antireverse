// Types of engine-child.mjs (plain JavaScript, loaded by `node` under the permission model).
export interface EngineChannel<Init = unknown, In = unknown, Out = unknown> {
  readonly init: Init;
  next(): Promise<In>;
  send(message: Out): void;
  finish(message: Out): void;
}
export function openChannel<Init = unknown, In = unknown, Out = unknown>(): Promise<EngineChannel<Init, In, Out>>;

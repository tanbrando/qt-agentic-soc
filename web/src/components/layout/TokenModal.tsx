import { useState } from "react";
import { KeyRound, X } from "lucide-react";

interface Props {
  open: boolean;
  initialToken: string;
  onClose: () => void;
  onSave: (token: string) => void;
  onClear: () => void;
}

export function TokenModal({ open, initialToken, onClose, onSave, onClear }: Props) {
  const [value, setValue] = useState(initialToken);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/40 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-3xl border border-slate-200 bg-white p-6 shadow-2xl">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-teal-50 text-teal-600">
              <KeyRound className="h-4 w-4" />
            </span>
            <h3 className="text-base font-bold text-slate-900">Operator Token</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-full p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSave(value.trim());
          }}
          className="space-y-4"
        >
          <input
            type="password"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="ASP_OP_TOKEN..."
            autoFocus
            className="w-full rounded-2xl border border-slate-200 bg-slate-50 px-4 py-3 font-mono text-sm text-slate-800 focus:border-teal-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-teal-200/60"
          />
          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => {
                setValue("");
                onClear();
              }}
              className="rounded-full px-3.5 py-2 text-xs font-semibold text-rose-600 hover:bg-rose-50"
            >
              Xóa Token
            </button>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-full bg-slate-100 px-4 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-200"
              >
                Hủy
              </button>
              <button
                type="submit"
                className="v-pill-active rounded-full px-5 py-2 text-xs font-bold"
              >
                Kết nối
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}

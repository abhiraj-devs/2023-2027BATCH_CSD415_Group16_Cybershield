import React, { Component, ErrorInfo, ReactNode } from "react";
import { clearChunkReloadGuard, isChunkLoadError } from "../../utils/lazyWithRetry";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  isChunkError: boolean;
}

export default class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      errorMessage: "",
      isChunkError: false,
    };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    const chunkErr = isChunkLoadError(error);
    return {
      hasError: true,
      errorMessage: error?.message || "An unexpected rendering error occurred.",
      isChunkError: chunkErr,
    };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("Application render error:", error, errorInfo);
  }

  handleReload = () => {
    clearChunkReloadGuard();
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen w-full bg-[#030303] text-zinc-100 flex items-center justify-center p-6 font-sans">
          <div className="w-full max-w-md rounded-xl bg-[#0c0c0c] border border-zinc-800 p-6 space-y-4 shadow-2xl">
            <div className="space-y-1">
              <h1 className="text-lg font-bold text-white">
                {this.state.isChunkError ? "App update available" : "Something went wrong"}
              </h1>
              <p className="text-xs text-zinc-400 leading-relaxed">
                {this.state.isChunkError
                  ? "A module bundle changed or failed to download. Reload the page to fetch the latest version."
                  : "CyberShield hit a display error and recovered safely instead of showing a blank screen."}
              </p>
            </div>
            {this.state.errorMessage && (
              <div className="p-3 rounded-lg bg-[#141416] border border-zinc-800 text-[11px] font-mono text-rose-300 break-words">
                {this.state.errorMessage}
              </div>
            )}
            <div className="flex gap-2">
              <button
                type="button"
                onClick={this.handleReload}
                className="flex-1 py-2.5 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold transition-colors cursor-pointer"
              >
                Reload App
              </button>
              <button
                type="button"
                onClick={() => this.setState({ hasError: false, errorMessage: "" })}
                className="py-2.5 px-4 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 text-zinc-200 text-xs font-semibold transition-colors cursor-pointer"
              >
                Try Again
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

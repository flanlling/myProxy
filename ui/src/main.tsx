import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './styles.css';

class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div
          style={{
            padding: 28,
            color: '#f87171',
            background: '#0b1120',
            height: '100vh',
            fontFamily: 'Consolas, monospace',
          }}
        >
          <h2 style={{ marginBottom: 12 }}>界面渲染发生异常</h2>
          <pre
            style={{
              whiteSpace: 'pre-wrap',
              background: '#111827',
              padding: 14,
              borderRadius: 8,
              border: '1px solid #334155',
              color: '#fca5a5',
            }}
          >
            {this.state.error.stack || this.state.error.message}
          </pre>
          <button
            className="btn primary"
            style={{ marginTop: 14 }}
            onClick={() => window.location.reload()}
          >
            重新加载界面
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);

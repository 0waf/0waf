import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { api } from './api';
import { ApiProvider } from './api/context';
import { AuthGate } from './App';
import { AuthProvider } from './auth/AuthContext';
import { ToastProvider } from './state/ToastContext';
import './styles.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ApiProvider client={api}>
      <AuthProvider>
        <ToastProvider>
          <BrowserRouter>
            <AuthGate />
          </BrowserRouter>
        </ToastProvider>
      </AuthProvider>
    </ApiProvider>
  </StrictMode>,
);

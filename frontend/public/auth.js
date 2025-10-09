// frontend/public/auth.js

const API_BASE = '/api/v1';

document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('loginForm');
    const signupForm = document.getElementById('signupForm');
    
    if (loginForm) {
        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const formData = new FormData(loginForm);
            const btn = loginForm.querySelector('button[type="submit"]');
            setLoading(btn, true);

            try {
                const res = await fetch(`${API_BASE}/auth/token`, {
                    method: 'POST',
                    body: formData
                });
                
                const data = await res.json();

                if (!res.ok) {
                    // Pass the whole data object to the error handler
                    throw data;
                }

                localStorage.setItem('accessToken', data.access_token);
                window.location.href = '/dashboard.html';

            } catch (err) {
                showError(err); // Pass the error object
            } finally {
                setLoading(btn, false);
            }
        });
    }

    if (signupForm) {
        signupForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const email = signupForm.querySelector('#email').value;
            const password = signupForm.querySelector('#password').value;
            const btn = signupForm.querySelector('button[type="submit"]');
            setLoading(btn, true);
            
            try {
                const res = await fetch(`${API_BASE}/auth/signup`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });

                const data = await res.json();
                
                if (!res.ok) {
                    // Pass the whole data object to the error handler
                    throw data;
                }

                localStorage.setItem('accessToken', data.access_token);
                window.location.href = '/dashboard.html';

            } catch (err) {
                showError(err); // Pass the error object
            } finally {
                setLoading(btn, false);
            }
        });
    }
});

function setLoading(btn, isLoading) {
    if (!btn) return;
    const spinner = btn.querySelector('.btn-spinner');
    const text = btn.querySelector('.btn-text');
    btn.disabled = isLoading;
    if (isLoading) {
        spinner.classList.remove('hidden');
        text.classList.add('invisible');
    } else {
        spinner.classList.add('hidden');
        text.classList.remove('invisible');
    }
}

// --- NEW AND IMPROVED ERROR HANDLER ---
function showError(error) {
    const errorEl = document.getElementById('errorMessage');
    if (!errorEl) return;

    let message = 'An unexpected error occurred.';

    // Check if the error is a FastAPI validation error object
    if (error && error.detail && Array.isArray(error.detail)) {
        // Extract the first user-friendly message
        message = error.detail[0].msg;
    } 
    // Check if it's a simpler error object with a 'detail' string
    else if (error && error.detail) {
        message = error.detail;
    }
    
    errorEl.textContent = message;
    errorEl.classList.remove('hidden');
}
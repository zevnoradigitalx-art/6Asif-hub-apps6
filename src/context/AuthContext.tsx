import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  createUserWithEmailAndPassword,
  EmailAuthProvider,
  onAuthStateChanged,
  reauthenticateWithCredential,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signOut as firebaseSignOut,
  updatePassword,
  updateProfile,
  type User as FirebaseUser,
} from 'firebase/auth';
import {
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import {
  addFavoriteApp,
  bootstrapFirstAdmin,
  exchangeFirebaseSession,
  fetchCurrentUser,
  fetchUserFavorites,
  loginAdmin,
  removeFavoriteApp,
  updateUserProfile,
} from '../services/apiClient';
import {
  auth,
  db,
  handleFirestoreError,
  mapFirebaseAuthError,
  OperationType,
} from '../lib/firebase';
import { AuthUser } from '../types/app';

interface AuthContextValue {
  user: AuthUser | null;
  token: string | null;
  favoriteIds: Set<string>;
  authReady: boolean;
  isAuthenticated: boolean;
  isAdmin: boolean;
  signIn: (email: string, password: string) => Promise<AuthUser>;
  signUp: (payload: {
    name: string;
    email: string;
    password: string;
    confirmPassword: string;
  }) => Promise<AuthUser>;
  sendPasswordReset: (email: string) => Promise<string>;
  updateAccountProfile: (payload: {
    name: string;
    currentPassword?: string;
    newPassword?: string;
  }) => Promise<AuthUser>;
  signInAdmin: (email: string, password: string) => Promise<AuthUser>;
  claimFirstAdmin: (payload: {
    name: string;
    email: string;
    password: string;
    confirmPassword: string;
  }) => Promise<AuthUser>;
  signOut: () => void;
  refreshUser: () => Promise<void>;
  setUserDirectly: (user: AuthUser) => void;
  toggleFavorite: (appId: string) => Promise<boolean>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

async function ensureFirestoreUserProfile(
  firebaseUser: FirebaseUser,
  displayName: string,
): Promise<void> {
  const userPath = `users/${firebaseUser.uid}`;
  const userRef = doc(db, 'users', firebaseUser.uid);
  const email = (firebaseUser.email || '').trim().toLowerCase();
  const safeName =
    displayName.trim().length >= 2
      ? displayName.trim().slice(0, 80)
      : (email.split('@')[0] || 'User').slice(0, 80);

  try {
    const snap = await getDoc(userRef);
    if (!snap.exists()) {
      await setDoc(userRef, {
        uid: firebaseUser.uid,
        name: safeName,
        email,
        role: 'user',
        status: 'active',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, userPath);
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  // Backend session tokens stay in JS memory; Firebase Auth manages browser session persistence
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [favoriteIds, setFavoriteIds] = useState<Set<string>>(new Set());
  const [authReady, setAuthReady] = useState(false);

  const manualAuthInFlightRef = useRef(false);
  const userRoleRef = useRef<'admin' | 'user' | null>(null);

  useEffect(() => {
    userRoleRef.current = user?.role ?? null;
  }, [user]);

  const loadFavorites = useCallback(async (authToken: string) => {
    try {
      const list = await fetchUserFavorites(authToken);
      setFavoriteIds(new Set(list.map((a) => a.id)));
    } catch {
      setFavoriteIds(new Set());
    }
  }, []);

  useEffect(() => {
    if (!token) {
      setFavoriteIds(new Set());
      return;
    }
    void loadFavorites(token);
  }, [token, loadFavorites]);

  // Restore Firebase user session across page reloads
  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (firebaseUser) => {
      if (manualAuthInFlightRef.current) {
        setAuthReady(true);
        return;
      }

      if (!firebaseUser) {
        if (userRoleRef.current !== 'admin') {
          setToken(null);
          setUser(null);
        }
        setAuthReady(true);
        return;
      }

      try {
        const idToken = await firebaseUser.getIdToken();
        const res = await exchangeFirebaseSession(
          idToken,
          firebaseUser.displayName || undefined,
        );
        setToken(res.token);
        setUser(res.user);
      } catch (error) {
        console.warn('Unable to restore Firebase user session:', error);
        await firebaseSignOut(auth).catch(() => {});
        if (userRoleRef.current !== 'admin') {
          setToken(null);
          setUser(null);
        }
      } finally {
        setAuthReady(true);
      }
    });

    return () => unsubscribe();
  }, []);

  const signIn = useCallback(async (email: string, password: string) => {
    const cleanEmail = email.trim().toLowerCase();
    manualAuthInFlightRef.current = true;
    try {
      const credential = await signInWithEmailAndPassword(
        auth,
        cleanEmail,
        password,
      );
      const idToken = await credential.user.getIdToken();
      let res: { token: string; user: AuthUser };
      try {
        res = await exchangeFirebaseSession(
          idToken,
          credential.user.displayName || undefined,
        );
      } catch (backendErr) {
        await firebaseSignOut(auth).catch(() => {});
        throw backendErr;
      }

      void ensureFirestoreUserProfile(
        credential.user,
        res.user.name || credential.user.displayName || '',
      ).catch((fsErr) => {
        console.warn('Firestore profile sync warning:', fsErr);
      });

      setToken(res.token);
      setUser(res.user);
      return res.user;
    } catch (error) {
      throw new Error(mapFirebaseAuthError(error, 'Sign in failed.'));
    } finally {
      manualAuthInFlightRef.current = false;
    }
  }, []);

  const signUp = useCallback(
    async (payload: {
      name: string;
      email: string;
      password: string;
      confirmPassword: string;
    }) => {
      const cleanName = payload.name.trim();
      const cleanEmail = payload.email.trim().toLowerCase();

      if (cleanName.length < 2 || cleanName.length > 80) {
        throw new Error('Full name must be between 2 and 80 characters.');
      }
      if (payload.password.length < 8 || payload.password.length > 128) {
        throw new Error('Password must be between 8 and 128 characters.');
      }
      if (payload.password !== payload.confirmPassword) {
        throw new Error('Passwords do not match.');
      }

      manualAuthInFlightRef.current = true;
      let createdUser: FirebaseUser | null = null;
      try {
        const credential = await createUserWithEmailAndPassword(
          auth,
          cleanEmail,
          payload.password,
        );
        createdUser = credential.user;

        await updateProfile(credential.user, { displayName: cleanName });

        // Force token refresh after updateProfile so displayName claim is up to date
        const idToken = await credential.user.getIdToken(true);
        const res = await exchangeFirebaseSession(idToken, cleanName);

        await ensureFirestoreUserProfile(credential.user, cleanName).catch(
          (fsErr) => {
            console.warn('Firestore profile creation warning:', fsErr);
          },
        );

        setToken(res.token);
        setUser(res.user);
        return res.user;
      } catch (error) {
        if (createdUser) {
          await createdUser.delete().catch(() => firebaseSignOut(auth).catch(() => {}));
        }
        throw new Error(mapFirebaseAuthError(error, 'Registration failed.'));
      } finally {
        manualAuthInFlightRef.current = false;
      }
    },
    [],
  );

  const sendPasswordReset = useCallback(async (email: string) => {
    const cleanEmail = email.trim().toLowerCase();
    try {
      await sendPasswordResetEmail(auth, cleanEmail);
      return 'Password reset email sent. Please check your inbox and spam folder for the reset link.';
    } catch (error) {
      throw new Error(
        mapFirebaseAuthError(error, 'Unable to send password reset email.'),
      );
    }
  }, []);

  const updateAccountProfile = useCallback(
    async (payload: {
      name: string;
      currentPassword?: string;
      newPassword?: string;
    }) => {
      if (!token) {
        throw new Error('Authentication required.');
      }
      const cleanName = payload.name.trim();
      const firebaseUser = auth.currentUser;

      try {
        if (firebaseUser) {
          if (payload.newPassword) {
            if (!payload.currentPassword) {
              throw new Error('Current password is required to set a new password.');
            }
            if (!firebaseUser.email) {
              throw new Error('User email is unavailable for re-authentication.');
            }
            const cred = EmailAuthProvider.credential(
              firebaseUser.email,
              payload.currentPassword,
            );
            await reauthenticateWithCredential(firebaseUser, cred);
            await updatePassword(firebaseUser, payload.newPassword);
          }

          if (cleanName !== (firebaseUser.displayName || '')) {
            await updateProfile(firebaseUser, { displayName: cleanName });
          }

          const userRef = doc(db, 'users', firebaseUser.uid);
          try {
            await updateDoc(userRef, {
              name: cleanName,
              updatedAt: serverTimestamp(),
            });
          } catch (fsErr) {
            console.warn('Firestore profile update warning:', fsErr);
          }

          const updated = await updateUserProfile(token, { name: cleanName });
          setUser(updated);
          return updated;
        }

        const updated = await updateUserProfile(token, payload);
        setUser(updated);
        return updated;
      } catch (error) {
        throw new Error(
          mapFirebaseAuthError(error, 'Failed to update profile.'),
        );
      }
    },
    [token],
  );

  const signInAdmin = useCallback(async (email: string, password: string) => {
    const res = await loginAdmin({ email, password });
    setToken(res.token);
    setUser(res.user);
    return res.user;
  }, []);

  const claimFirstAdmin = useCallback(
    async (payload: {
      name: string;
      email: string;
      password: string;
      confirmPassword: string;
    }) => {
      const res = await bootstrapFirstAdmin(payload);
      setToken(res.token);
      setUser(res.user);
      return res.user;
    },
    [],
  );

  const signOut = useCallback(() => {
    setToken(null);
    setUser(null);
    setFavoriteIds(new Set());
    void firebaseSignOut(auth).catch(() => {});
  }, []);

  const refreshUser = useCallback(async () => {
    if (!token) return;
    const latest = await fetchCurrentUser(token);
    setUser(latest);
  }, [token]);

  const toggleFavorite = useCallback(
    async (appId: string) => {
      if (!token) {
        throw new Error('Please sign in to save favorite applications.');
      }
      const currentlyFav = favoriteIds.has(appId);
      if (currentlyFav) {
        await removeFavoriteApp(token, appId);
        setFavoriteIds((prev) => {
          const next = new Set(prev);
          next.delete(appId);
          return next;
        });
        return false;
      } else {
        await addFavoriteApp(token, appId);
        setFavoriteIds((prev) => new Set(prev).add(appId));
        return true;
      }
    },
    [token, favoriteIds],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      token,
      favoriteIds,
      authReady,
      isAuthenticated: Boolean(token && user),
      isAdmin: Boolean(token && user && user.role === 'admin'),
      signIn,
      signUp,
      sendPasswordReset,
      updateAccountProfile,
      signInAdmin,
      claimFirstAdmin,
      signOut,
      refreshUser,
      setUserDirectly: setUser,
      toggleFavorite,
    }),
    [
      user,
      token,
      favoriteIds,
      authReady,
      signIn,
      signUp,
      sendPasswordReset,
      updateAccountProfile,
      signInAdmin,
      claimFirstAdmin,
      signOut,
      refreshUser,
      toggleFavorite,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}

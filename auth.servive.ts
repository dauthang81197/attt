import { Injectable } from '@angular/core';
import { Router } from '@angular/router';
import { environment } from '@environments/environment';
import { ApiResponse, unwrapApi } from '@shared/models/api-response.model';
import { BehaviorSubject, Observable, Subscription, throwError, timer } from 'rxjs';
import { catchError, map, tap } from 'rxjs/operators';
import { LoginRequest, LoginResponse, User } from '../models/auth';
import { SystemHttpService } from './system-http.service';

@Injectable({
  providedIn: 'root',
})
export class AuthService {
  private readonly TOKEN_KEY = environment.auth.tokenKey;
  private readonly REFRESH_TOKEN_KEY = environment.auth.refreshTokenKey;
  private readonly USER_KEY = environment.auth.userKey;
  private readonly REMEMBER_ME_KEY = environment.auth.rememberMeKey;
  private readonly SSO_TOKEN_KEY = environment.auth.ssoTokenKey || 'ht_sso_token';
  private readonly TOKEN_EXPIRES_AT_KEY = 'token_expires_at';

  private currentUserSubject = new BehaviorSubject<User | null>(null);
  private isAuthenticatedSubject = new BehaviorSubject<boolean>(false);
  private isLoadingSubject = new BehaviorSubject<boolean>(false);

  public currentUser$ = this.currentUserSubject.asObservable();
  public isAuthenticated$ = this.isAuthenticatedSubject.asObservable();
  public isLoading$ = this.isLoadingSubject.asObservable();
  private refreshTimer$?: Subscription;

  constructor(
    private router: Router,
    private httpService: SystemHttpService,
  ) {
    this.initializeAuth();
  }

  /**
   * Fetch current user profile (/auth/me) and update state
   */
  fetchCurrentUser(): Observable<User> {
    return this.httpService.get<User>('/auth/me').pipe(
      map((res: ApiResponse<User>) => {
        if (!res?.success) throw new Error(res?.message || 'Failed to load profile');
        const user = res.data as User;
        if (user) {
          this.saveCurrentUser(user);
          this.currentUserSubject.next(user);
          this.isAuthenticatedSubject.next(true);
        }
        return user;
      }),
    );
  }

  /**
   * Initialize authentication state
   */
  private initializeAuth(): void {
    const token = this.getToken();
    const user = this.getCurrentUser();

    if (token && user) {
      this.currentUserSubject.next(user);
      this.isAuthenticatedSubject.next(true);
      this.scheduleTokenRefresh();
    }
  }

  /**
   * Set loading state
   */
  private setLoading(loading: boolean): void {
    this.isLoadingSubject.next(loading);
  }

  /**
   * Get stored token
   */
  getToken(): string | null {
    return localStorage.getItem(this.TOKEN_KEY);
  }

  /**
   * Get stored refresh token
   */
  getRefreshToken(): string | null {
    return localStorage.getItem(this.REFRESH_TOKEN_KEY);
  }

  /**
   * Get current user from localStorage
   */
  getCurrentUser(): User | null {
    const userStr = localStorage.getItem(this.USER_KEY);
    return userStr ? JSON.parse(userStr) : null;
  }

  /**
   * Get remember me setting
   */
  getRememberMe(): boolean {
    return localStorage.getItem(this.REMEMBER_ME_KEY) === 'true';
  }

  /**
   * Save token
   */
  private saveToken(token: string): void {
    localStorage.setItem(this.TOKEN_KEY, token);
  }

  private saveSsoRole(role: string): void {
    sessionStorage.setItem('sso-role', role);
  }

  /**
   * Save refresh token
   */
  private saveRefreshToken(refreshToken: string): void {
    localStorage.setItem(this.REFRESH_TOKEN_KEY, refreshToken);
  }

  /**
   * Save current user to localStorage
   */
  private saveCurrentUser(user: User): void {
    localStorage.setItem(this.USER_KEY, JSON.stringify(user));
  }

  /**
   * Save remember me setting
   */
  private saveRememberMe(rememberMe: boolean): void {
    localStorage.setItem(this.REMEMBER_ME_KEY, rememberMe.toString());
  }

  /**
   * Clear all auth data
   */
  private clearAuthData(): void {
    localStorage.removeItem(this.TOKEN_KEY);
    localStorage.removeItem(this.REFRESH_TOKEN_KEY);
    localStorage.removeItem(this.USER_KEY);
    localStorage.removeItem(this.REMEMBER_ME_KEY);
    localStorage.removeItem(this.SSO_TOKEN_KEY);
    sessionStorage.removeItem('login-with-sso');
    sessionStorage.removeItem('sso-role');
  }

  /**
   * Login user
   */
  login(credentials: LoginRequest, rememberMe: boolean = false): Observable<LoginResponse> {
    this.setLoading(true);

    const loginData = { ...credentials, rememberMe };

    // Không gửi Authorization header khi login
    return this.httpService.post<LoginResponse>('/auth/login', loginData, { skipAuth: true }).pipe(
      map((response: ApiResponse<LoginResponse>): LoginResponse => unwrapApi(response)),
      tap((response) => {
        this.handleLoginSuccess(response, rememberMe);
        this.setLoading(false);
      }),
      catchError((error) => {
        this.setLoading(false);
        return throwError(() => error);
      }),
    );
  }

  /**
   * Login via SSO ticket
   */
  loginWithSso(ticket: string, service?: string): Observable<LoginResponse> {
    this.setLoading(true);
    // Không gửi Authorization header khi login SSO
    return this.httpService.post<LoginResponse>('/auth/sso/login', { ticket, service }, { skipAuth: true }).pipe(
      map((response: ApiResponse<LoginResponse>): LoginResponse => unwrapApi(response)),
      tap((response) => {
        this.handleLoginSuccess(response, true);
        this.setLoading(false);
        sessionStorage.setItem('login-with-sso', 'true');
      }),
      catchError((error) => {
        this.setLoading(false);
        return throwError(() => error);
      }),
    );
  }

  /**
   * Get SSO login URL
   */
  getSsoLoginUrl(service?: string): Observable<string | null> {
    const options = service ? { params: { service } } : undefined;
    return this.httpService
      .get<{ loginUrl: string }>('/auth/sso/login-url', options)
      .pipe(map((res: ApiResponse<{ loginUrl: string }>) => unwrapApi(res)?.loginUrl || null));
  }

  /**
   * Logout user
   */
  logout(): Observable<any> {
    this.setLoading(true);
    return this.httpService.post('/auth/logout', {}).pipe(
      tap(() => {
        this.clearAuthData();
        this.currentUserSubject.next(null);
        this.isAuthenticatedSubject.next(false);
        this.setLoading(false);
        this.router.navigate(['/auth/login']);
      }),
      catchError((error) => {
        // Even if logout fails on server, clear local data
        this.clearAuthData();
        this.currentUserSubject.next(null);
        this.isAuthenticatedSubject.next(false);
        this.setLoading(false);
        this.router.navigate(['/auth/login']);
        return throwError(() => error);
      }),
    );
  }

  /**
   * Refresh token
   */
  refreshToken(): Observable<LoginResponse> {
    const refreshToken = this.getRefreshToken();
    if (!refreshToken) {
      return throwError(() => new Error('No refresh token available'));
    }

    // Không gửi Authorization header khi refresh token
    return this.httpService.post<LoginResponse>('/auth/refresh', { refreshToken }, { skipAuth: true }).pipe(
      map((response: ApiResponse<LoginResponse>): LoginResponse => unwrapApi(response)),
      tap((response) => {
        this.handleLoginSuccess(response, this.getRememberMe());
      }),
    );
  }

  /**
   * Force logout on client side (không gọi API logout)
   * dùng cho trường hợp token hết hạn (401/403) từ interceptor.
   */
  forceLogout(isRedeployed?: boolean): void {
    this.clearAuthData();
    this.currentUserSubject.next(null);
    this.isAuthenticatedSubject.next(false);
    if (isRedeployed) {
      //Hard force reload nếu redeploy để clear session và chunk file
      // prevent reload loop
      if (sessionStorage.getItem('IS_REDEPLOYED')) {
        return;
      }

      sessionStorage.setItem('IS_REDEPLOYED', '1');
      sessionStorage.setItem('APP_UPDATED', '1');

      // HARD reload
      window.location.href = '/?v=' + new Date().getTime();
    } else {
      this.router.navigate(['/auth/login']);
    }
  }

  /**
   * Handle successful login response
   */
  private handleLoginSuccess(response: LoginResponse, rememberMe: boolean = false): void {
    this.saveToken(response.accessToken);
    this.saveRefreshToken(response.refreshToken);
    this.saveTokenExpiry(response.expiresAt.toString());
    this.scheduleTokenRefresh();
    if ((response as any)?.ssoToken) {
      this.saveSsoToken((response as any).ssoToken as string);
      const ssoRole = (response as any)?.roles?.map((role: any) => role.roleCode).join(',');
      this.saveSsoRole(ssoRole);
    } else {
      localStorage.removeItem(this.SSO_TOKEN_KEY);
    }

    this.saveCurrentUser(response.user);
    this.saveRememberMe(rememberMe);

    this.currentUserSubject.next(response.user);
    this.isAuthenticatedSubject.next(true);

    // Don't navigate here, let the component handle navigation
  }

  /**
   * Set remember me setting (public method)
   */
  setRememberMe(rememberMe: boolean): void {
    this.saveRememberMe(rememberMe);
  }

  /** Update profile */
  updateProfile(payload: Partial<User>): Observable<User> {
    this.setLoading(true);
    return this.httpService.put<User>('/auth/me', payload).pipe(
      map((res: ApiResponse<User>) => {
        if (!res?.success) throw new Error(res?.message || 'Update profile failed');
        const user = res.data as User;
        if (user) {
          this.saveCurrentUser(user);
          this.currentUserSubject.next(user);
        }
        this.setLoading(false);
        return user;
      }),
      catchError((err) => {
        this.setLoading(false);
        return throwError(() => err);
      }),
    );
  }

  /**
   * Check if user is authenticated
   */
  isAuthenticated(): boolean {
    return this.isAuthenticatedSubject.value;
  }

  /**
   * Get current user value
   */
  getCurrentUserValue(): User | null {
    return this.currentUserSubject.value;
  }

  getSsoToken(): string | null {
    return localStorage.getItem(this.SSO_TOKEN_KEY);
  }

  private saveSsoToken(token: string): void {
    if (token) {
      localStorage.setItem(this.SSO_TOKEN_KEY, token);
    }
  }

  getUserList(query?: any): Observable<any> {
    return this.httpService.get(`/system/employees`, { params: query }).pipe(map((res: ApiResponse) => unwrapApi(res)));
  }

  getUserById(id: number): Observable<any> {
    return this.httpService.get(`/system/employees/${id}`).pipe(map((res: ApiResponse) => unwrapApi(res)));
  }

  private saveTokenExpiry(expiresAt: string): void {
    localStorage.setItem(this.TOKEN_EXPIRES_AT_KEY, new Date(expiresAt).getTime().toString());
  }

  getTokenExpiryTime(): number | null {
    const value = localStorage.getItem(this.TOKEN_EXPIRES_AT_KEY);
    return value ? Number(value) : null;
  }

  scheduleTokenRefresh(): void {
    const expiresAt = this.getTokenExpiryTime();
    const refreshToken = this.getRefreshToken();

    if (!expiresAt || !refreshToken) return;

    this.refreshTimer$?.unsubscribe();

    const refreshAt = expiresAt - 60_000;
    const delay = Math.max(refreshAt - Date.now(), 0);

    this.refreshTimer$ = timer(delay).subscribe(() => {
      this.refreshToken().subscribe();
    });
  }

  getMenu(): Observable<any> {
    return this.httpService.get(`/system/menus`).pipe(map((res: ApiResponse) => unwrapApi(res)));
  }

  getPermissionByUrl(urls: { method: string; resourceUrl: string }[]): Observable<any> {
    return this.httpService.post(`/system/permissions`, urls).pipe(map((res: ApiResponse) => unwrapApi(res)));
  }

  isAdmin() {
    const role = sessionStorage.getItem('sso-role');
    if (!role) return false;
    return role
      .split(',')
      .map((r) => r.trim())
      .includes('SYS_ADMIN');
  }

  //   Generate Avatar
  computeInitials(text?: string): string {
    if (!text) return 'U';
    const parts = text.trim().split(/\s+/);
    if (parts.length === 1) return parts[0].substring(0, 1).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  getUserNextStep(query?: any): Observable<any> {
    return this.httpService.get(`/system/employees/get-user-next-step`, { params: query }).pipe(map((res: ApiResponse) => unwrapApi(res)));
  }
}


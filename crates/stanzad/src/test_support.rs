use std::fmt;
use std::panic::Location;
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Test helper trait converting `Result`/`Option` into `Result<T, String>` with
/// caller location information, avoiding `unwrap()`/`expect()`.
pub trait Must<T> {
    #[track_caller]
    fn must(self) -> Result<T, String>;
}

impl<T, E: fmt::Display> Must<T> for Result<T, E> {
    #[track_caller]
    fn must(self) -> Result<T, String> {
        let loc = Location::caller();
        self.map_err(|err| {
            format!(
                "{}:{}:{}: unexpected Err: {err}",
                loc.file(),
                loc.line(),
                loc.column()
            )
        })
    }
}

impl<T> Must<T> for Option<T> {
    #[track_caller]
    fn must(self) -> Result<T, String> {
        let loc = Location::caller();
        self.ok_or_else(|| {
            format!(
                "{}:{}:{}: unexpected None",
                loc.file(),
                loc.line(),
                loc.column()
            )
        })
    }
}

/// Test helper trait asserting a `Result` is `Err`, returning `Result<E, String>`
/// with caller location information.
pub trait MustErr<E> {
    #[track_caller]
    fn must_err(self) -> Result<E, String>;
}

impl<T: fmt::Debug, E> MustErr<E> for Result<T, E> {
    #[track_caller]
    fn must_err(self) -> Result<E, String> {
        let loc = Location::caller();
        match self {
            Err(err) => Ok(err),
            Ok(val) => Err(format!(
                "{}:{}:{}: expected Err, got Ok({val:?})",
                loc.file(),
                loc.line(),
                loc.column()
            )),
        }
    }
}

/// Acquires a `Mutex`, recovering the inner guard if poisoned.
pub fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a `RwLock` for reading, recovering the inner guard if poisoned.
pub fn read_unpoison<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a `RwLock` for writing, recovering the inner guard if poisoned.
pub fn write_unpoison<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn must_returns_ok_and_formats_err() -> Result<(), String> {
        let ok_res: Result<i32, &str> = Ok(42);
        assert_eq!(ok_res.must()?, 42);

        let err_res: Result<i32, &str> = Err("boom");
        let msg = err_res.must().must_err()?;
        assert!(msg.contains("unexpected Err: boom"));

        let some_val: Option<&str> = Some("hello");
        assert_eq!(some_val.must()?, "hello");

        let none_val: Option<&str> = None;
        let none_msg = none_val.must().must_err()?;
        assert!(none_msg.contains("unexpected None"));

        Ok(())
    }

    #[test]
    fn lock_unpoison_recovers_after_poison() -> Result<(), String> {
        let mutex = std::sync::Arc::new(Mutex::new(7_u32));
        let mutex_clone = std::sync::Arc::clone(&mutex);
        let _ = std::thread::spawn(move || {
            let mut guard = lock_unpoison(&mutex_clone);
            *guard = 99;
            panic!("intentional poison");
        })
        .join();

        let guard = lock_unpoison(&mutex);
        assert_eq!(*guard, 99);
        Ok(())
    }
}

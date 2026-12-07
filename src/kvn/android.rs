//! JNI functions for Android, next to those in `ffi::android`. `kvn/android` declares both.

use std::{io, sync::Arc};

use jni::{
    EnvUnowned, JavaVM, Outcome,
    objects::{Global, JClass, JObject, JString, JValue},
    refs::Reference,
    sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong},
};

use super::session::{self, Host, StoppedCallback, TrafficCallback};
use crate::tun::FnSocketProtector;

type Callback = Global<JObject<'static>>;

/// What a start takes from the JVM.
struct Arguments {
    config: String,
    vm: JavaVM,
    protect: Callback,
    traffic: Option<Callback>,
    stopped: Option<Callback>,
}

/// Runs a call into the app. An exception it throws has no Java caller to go to, and would break
/// the next call on this thread.
fn call<T>(
    vm: &JavaVM,
    run: impl FnOnce(&mut jni::Env) -> jni::errors::Result<T>,
) -> io::Result<T> {
    vm.attach_current_thread(|env| {
        let result = run(env);
        if env.exception_check() {
            env.exception_clear();
        }
        result
    })
    .map_err(|error: jni::errors::Error| io::Error::other(error.to_string()))
}

fn log_error(what: &str, result: io::Result<()>) {
    if let Err(error) = result {
        log::warn!("The {what} callback failed: {error}");
    }
}

impl Arguments {
    fn read(
        env: &mut jni::Env,
        config: &JString,
        protect: &JObject,
        traffic: &JObject,
        stopped: &JObject,
    ) -> jni::errors::Result<Self> {
        let optional = |env: &mut jni::Env, object: &JObject| {
            (!object.is_null())
                .then(|| env.new_global_ref(object))
                .transpose()
        };
        Ok(Self {
            config: config.try_to_string(env)?,
            vm: env.get_java_vm()?,
            protect: env.new_global_ref(protect)?,
            traffic: optional(env, traffic)?,
            stopped: optional(env, stopped)?,
        })
    }

    fn start(self) -> Result<u32, ()> {
        let vm = Arc::new(self.vm);
        let protect = {
            let (vm, callback) = (vm.clone(), self.protect);
            move |fd| {
                let protected = call(&vm, |env| {
                    env.call_method(
                        &*callback,
                        jni::jni_str!("protect"),
                        jni::jni_sig!("(I)Z"),
                        &[JValue::Int(fd)],
                    )?
                    .z()
                })?;
                if protected {
                    Ok(())
                } else {
                    Err(io::Error::other("VpnService.protect() returned false"))
                }
            }
        };
        let traffic = self.traffic.map(|callback| {
            let vm = vm.clone();
            Box::new(move |upload: u64, download: u64| {
                let result = call(&vm, |env| {
                    env.call_method(
                        &*callback,
                        jni::jni_str!("onTrafficUpdate"),
                        jni::jni_sig!("(JJ)V"),
                        &[JValue::Long(upload as i64), JValue::Long(download as i64)],
                    )?
                    .v()
                });
                log_error("traffic", result);
            }) as TrafficCallback
        });
        let stopped = self.stopped.map(|callback| {
            Box::new(move |id: u32, reason: &str| {
                let result = call(&vm, |env| {
                    let reason = env.new_string(reason)?;
                    env.call_method(
                        &*callback,
                        jni::jni_str!("onStopped"),
                        jni::jni_sig!("(JLjava/lang/String;)V"),
                        &[JValue::Long(id.into()), JValue::Object(&reason)],
                    )?
                    .v()
                });
                log_error("stopped", result);
            }) as StoppedCallback
        });
        let host = Host {
            protector: Arc::new(FnSocketProtector::new(protect)),
            traffic,
            stopped,
        };
        session::start(&self.config, None, host)
    }
}

fn java_string<'local>(mut unowned: EnvUnowned<'local>, string: &str) -> JString<'local> {
    match unowned
        .with_env(|env| env.new_string(string))
        .into_outcome()
    {
        Outcome::Ok(string) => string,
        // The JVM is out of memory.
        _ => JString::null(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_startSession<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    config: JString<'local>,
    protect: JObject<'local>,
    traffic: JObject<'local>,
    stopped: JObject<'local>,
) -> jlong {
    let arguments = unowned
        .with_env(|env| Arguments::read(env, &config, &protect, &traffic, &stopped))
        .into_outcome();
    match arguments {
        // Outside of `with_env`, as this blocks.
        Outcome::Ok(arguments) => arguments.start().map_or(-1, jlong::from),
        Outcome::Err(error) => {
            log::error!("start: {error}");
            -1
        }
        Outcome::Panic(_) => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_stopSession(
    _env: EnvUnowned,
    _class: JClass,
    session: jlong,
) -> jboolean {
    if session::stop(session) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_networkChanged(
    _env: EnvUnowned,
    _class: JClass,
) -> jint {
    super::hooks::network_changed() as jint
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_getLastError<'local>(
    unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    match session::last_error() {
        Some(error) => java_string(unowned, &error),
        None => JString::null(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_getStats<'local>(
    unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    java_string(unowned, &session::stats())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_setLogLevel<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    log_level: JString<'local>,
) -> jint {
    let level = unowned
        .with_env(|env| log_level.try_to_string(env))
        .into_outcome();
    match level {
        Outcome::Ok(level) if session::set_log_level(&level) => 0,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_shoesproxy_ShoesNative_maxLogLevel<'local>(
    unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    java_string(unowned, &session::max_log_level().to_string_lossy())
}

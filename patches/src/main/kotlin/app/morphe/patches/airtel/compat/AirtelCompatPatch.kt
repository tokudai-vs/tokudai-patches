package app.morphe.patches.airtel.compat

import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.patch.bytecodePatch
import app.morphe.patcher.patch.mutableClassDefBy
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

@Suppress("unused")
val airtelCompatPatch = bytecodePatch(
    name = "Airtel environment compatibility",
    description = "Prevents false-positive environment dialogs and early process termination.",
    default = false,
) {
    execute {
        val origSha256 = "71:70:F9:C3:5A:C5:96:6C:16:87:37:20:89:AF:55:71:3D:AC:C1:76:35:BA:D2:48:37:0D:A6:7D:DF:84:72:B6"

        // 1. Skip PairIP license check & neutralize its System.exit(0) runnable
        runCatching {
            mutableClassDefBy("Lcom/pairip/licensecheck/LicenseClient;").methods
                .first { it.name == "checkLicense" }
                .addInstructions(0, "return-void")
        }
        runCatching {
            mutableClassDefBy("Lcom/pairip/licensecheck/LicenseClient\$1;").methods
                .first { it.name == "run" && it.returnType == "V" }
                .addInstructions(0, "return-void")
        }

        // 2. Spoof Play Store installer check in M5.n.S(PackageManager, String)
        runCatching {
            mutableClassDefBy("LM5/n;").methods
                .first {
                    it.name == "S" &&
                        it.returnType == "Z" &&
                        it.parameters.map { p -> p.type } == listOf("Landroid/content/pm/PackageManager;", "Ljava/lang/String;")
                }
                .addInstructions(
                    0,
                    """
                        const/4 v0, 0x1
                        return v0
                    """
                )
        }

        // 3. Neutralize C1965y1.invokeSuspend & U0.x
        runCatching {
            mutableClassDefBy("Ly1;").methods
                .first { it.name == "invokeSuspend" && it.returnType == "Ljava/lang/Object;" }
                .addInstructions(
                    0,
                    """
                        sget-object v0, Lkotlin/Unit;->INSTANCE:Lkotlin/Unit;
                        return-object v0
                    """
                )
        }
        runCatching {
            mutableClassDefBy("LU0;").methods
                .first { it.name == "x" && it.returnType == "V" }
                .addInstructions(0, "return-void")
        }

        // 4. Kill the 8000ms U1 runnable calling FNatives.x(int) -> Void
        runCatching {
            mutableClassDefBy("LU1;").methods
                .first { it.name == "run" && it.returnType == "V" }
                .addInstructions(0, "return-void")
        }

        // 5. Mute Talsec threat broadcast receiver (u1.q) & SecurityCheckActivity launcher
        runCatching {
            mutableClassDefBy("Lu1/q;").methods
                .first { it.name == "onReceive" && it.returnType == "V" }
                .addInstructions(0, "return-void")
        }
        runCatching {
            mutableClassDefBy("Lcom/myairtelapp/r;").methods
                .first { it.name == "h" && it.returnType == "V" && it.parameters.size == 1 }
                .addInstructions(0, "return-void")
        }

        runCatching {
            val c9l = mutableClassDefBy("LC9/l;").methods.first { it.name == "run" }
            val insns = c9l.implementation!!.instructions.toList()
            insns.forEachIndexed { idx, insn ->
                if (insn.opcode == Opcode.INVOKE_STATIC) {
                    val ref = (insn as ReferenceInstruction).reference as MethodReference
                    if (ref.name == "exit" || ref.name == "killProcess") {
                        c9l.replaceInstruction(idx, "nop")
                    }
                }
            }
        }

        // 6. Stub non-native Java root checks
        listOf(
            "Lcom/myairtelapp/utils/Z;" to listOf("M"),
            "Lin/juspay/hypersdk/data/SessionInfo;" to listOf("isRooted"),
        ).forEach { (desc, names) ->
            runCatching {
                val cls = mutableClassDefBy(desc)
                cls.methods.filter { it.name in names && it.returnType == "Z" }.forEach { m ->
                    m.addInstructions(
                        0,
                        """
                            const/4 v0, 0x0
                            return v0
                        """
                    )
                }
            }
        }

        // 7. Stub JNI root/Frida/Magisk call sites in callers
        val nativeTargets = setOf(
            "Lcom/nativeRootChecker/RootCheckerNative;->isFridaDetected()Z",
            "Lcom/nativeRootChecker/RootCheckerNative;->isMagiskDetected()Z",
            "Lcom/myairtelapp/utils/nativesecurity/NativeSecurity;->isRootedDeviceNative()Z",
            "Lcom/myairtelapp/utils/nativesecurity/NativeSecurity;->isDebuggerAttached()Z",
            "Lcom/myairtelapp/utils/nativesecurity/NativeSecurity;->isEmulatorDetected()Z",
            "Lcom/myairtelapp/utils/nativesecurity/NativeDeviceInfoCheck;->isRootedDeviceNative()Z",
            "Lcom/myairtelapp/utils/nativesecurity/NativeDeviceInfoCheck;->isDebuggerAttached()Z",
            "Lcom/myairtelapp/utils/nativesecurity/NativeDeviceInfoCheck;->isEmulatorDetected()Z",
        )
        listOf(
            "Lcom/myairtelapp/utils/nativesecurity/UpiSecurityManagerImplV2;",
            "Lqm/b;",
            "Lhc/u;",
        ).forEach { callerDesc ->
            runCatching {
                mutableClassDefBy(callerDesc).methods.forEach { m ->
                    val insns = m.implementation?.instructions?.toList() ?: return@forEach
                    for (idx in 0 until insns.size - 1) {
                        val insn = insns[idx]
                        if (insn.opcode == Opcode.INVOKE_VIRTUAL || insn.opcode == Opcode.INVOKE_STATIC) {
                            val ref = (insn as ReferenceInstruction).reference.toString()
                            if (ref in nativeTargets && insns[idx + 1].opcode == Opcode.MOVE_RESULT) {
                                val reg = (insns[idx + 1] as OneRegisterInstruction).registerA
                                m.replaceInstruction(idx, "nop")
                                m.replaceInstruction(idx + 1, "const/16 v$reg, 0x0")
                            }
                        }
                    }
                }
            }
        }

        // 8. Return original Play Store signing digest from Z.B()
        runCatching {
            mutableClassDefBy("Lcom/myairtelapp/utils/Z;").methods
                .first { it.name == "B" && it.returnType == "Ljava/lang/String;" }
                .addInstructions(
                    0,
                    """
                        const-string v0, "$origSha256"
                        return-object v0
                    """
                )
        }

        // 9. Disable AppiCrypt v2 cryptogram endpoints (verifyOtp & digitalProfile) -> use standard endpoints
        runCatching {
            mutableClassDefBy("LNc/f;").methods
                .first { it.name == "d" && it.returnType == "Z" && it.parameters.isEmpty() }
                .addInstructions(
                    0,
                    """
                        const/4 v0, 0x0
                        return v0
                    """
                )
        }.onFailure { println("PATCH MISS Nc.f.d: ${it.message}") }
    }
}

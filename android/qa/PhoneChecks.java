package org.harbor.testnet.qa;

import android.accessibilityservice.AccessibilityService;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Instrumentation;
import android.app.UiAutomation;
import android.content.Intent;
import android.graphics.Bitmap;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.EditText;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

// Test APK only. There is no test command channel in the shipping app. Drive
// the actual Slint touch targets and OS input dialogs on a disposable emulator.
public final class PhoneChecks extends Instrumentation {
    static final String FIXTURE="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    static final String PASSWORD="0123456789abcdef0123456789abcdef";
    private static final int ROW=0x0B0B0D,PRIMARY=0x0A372D,SECONDARY=0x111317;
    Activity app;
    View surface;
    Handler renderer;
    String phase="guard";
    File wallet;
    private boolean permitted, camera;
    private String fixturePreviewDiagnostic="not-observed";
    private String scenario="setup", cameraMode="";
    private String network="testnet4";
    private String expectedAddress="tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    private String expectedAmountSats="";
    @Override public void onCreate(Bundle args){
        super.onCreate(args);
        permitted=args!=null&&args.getString("empty_avd","").equals("confirmed");
        cameraMode=args==null?"":args.getString("camera","");
        camera="fixture".equals(cameraMode);
        if(args!=null){
            scenario=args.getString("scenario","setup");
            network=args.getString("network","testnet4");
            expectedAddress=args.getString("expected_address",expectedAddress);
            expectedAmountSats=args.getString("expected_amount_sats","");
        }
        check("testnet4".equals(network)||"regtest".equals(network));
        start();
    }
    private void step(String name){
        phase=name;
        Bundle out=new Bundle();
        out.putString("step",name);
        sendStatus(1,out);
    }
    private static void check(boolean ok){if(!ok)throw new AssertionError();}
    private Object field(Object obj,String name) {
        Class<?> type=obj.getClass();
        while(type!=null){
            try{
                Field f=type.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            }catch(NoSuchFieldException missing){
                type=type.getSuperclass();
            }catch(IllegalAccessException denied){
                throw new AssertionError(denied);
            }
        }
        throw new AssertionError(new NoSuchFieldException(name));
    }
    private interface Query{boolean now();}
    private void await(Query test,long ms){
        long until=SystemClock.uptimeMillis()+ms;
        while(SystemClock.uptimeMillis()<until){
            boolean[] result={false};
            Throwable[] failure={null};
            runOnMainSync(()->{try{result[0]=test.now();}catch(Throwable e){failure[0]=e;}});
            if(failure[0]!=null)throw new AssertionError(failure[0]);
            if(result[0])return;
            SystemClock.sleep(60);
        }
        throw new AssertionError("timeout");
    }
    private void drain() throws Exception{
        // UI queue -> renderer -> UI queue -> renderer -> UI queue
        for(int j=0;j<3;j++){
            runOnMainSync(()->{});
            CountDownLatch done=new CountDownLatch(1);
            check(renderer.post(done::countDown));
            check(done.await(70,TimeUnit.SECONDS));
        }
        await(()->!(Boolean)field(app,"pendingPaint")&&!(Boolean)field(app,"waiting"),60000);
    }
    // Only sample the left margin's flat button colors, never render, read
    // text from, save, or export any screen or generated secret.
    private int position(int color,int index){
        Bitmap frame=(Bitmap)field(surface,"bitmap");
        if(frame==null||frame.getHeight()<1)return -1;
        float dp=app.getResources().getDisplayMetrics().density;
        int x=Math.round(29*dp);
        int start=-1,count=0;
        for(int y=Math.round(65*dp);y<frame.getHeight();y++){
            if((frame.getPixel(x,y)&0xFFFFFF)==color){
                if(start<0)start=y;
            }else if(start>=0){
                if(y-start>32*dp&&count++==index)return (y+start)/2;
                start=-1;
            }
        }
        return -1;
    }
    private void tap(int color,int index)throws Exception{
        drain();
        await(()->position(color,index)>0,15000);
        runOnMainSync(()->{
            float y=position(color,index),x=surface.getWidth()/2f;
            long now=SystemClock.uptimeMillis();
            MotionEvent down=MotionEvent.obtain(now,now,MotionEvent.ACTION_DOWN,x,y,0);
            MotionEvent up=MotionEvent.obtain(now,now+50,MotionEvent.ACTION_UP,x,y,0);
            surface.dispatchTouchEvent(down);
            surface.dispatchTouchEvent(up);
            down.recycle();up.recycle();
        });
        drain();
    }
    private void tapTab(int index)throws Exception{
        check(index>=0&&index<5);
        drain();
        runOnMainSync(()->{
            float width=surface.getWidth();
            float height=surface.getHeight();
            float dp=app.getResources().getDisplayMetrics().density;
            float x=width*(index+0.5f)/5f;
            float y=height-36*dp;
            long now=SystemClock.uptimeMillis();
            MotionEvent down=MotionEvent.obtain(now,now,MotionEvent.ACTION_DOWN,x,y,0);
            MotionEvent up=MotionEvent.obtain(now,now+50,MotionEvent.ACTION_UP,x,y,0);
            surface.dispatchTouchEvent(down);
            surface.dispatchTouchEvent(up);
            down.recycle();up.recycle();
        });
        drain();
    }
    private boolean containsPromptTitle(AccessibilityNodeInfo node,String title){
        if(node==null)return false;
        try{
            CharSequence text=node.getText();
            if(text!=null&&title.contentEquals(text))return true;
            for(int i=0;i<node.getChildCount();i++){
                if(containsPromptTitle(node.getChild(i),title))return true;
            }
            return false;
        }finally{
            node.recycle();
        }
    }
    private boolean systemPromptVisible(String title){
        AccessibilityNodeInfo root=getUiAutomation().getRootInActiveWindow();
        if(root==null)return false;
        CharSequence packageName=root.getPackageName();
        if(packageName==null||(!"android".contentEquals(packageName)
            &&!"com.android.systemui".contentEquals(packageName)
            &&!"org.harbor.wallet".contentEquals(packageName))){
            root.recycle();
            return false;
        }
        return containsPromptTitle(root,title);
    }
    private void waitForSystemPrompt(String title,String phase)throws Exception{
        step(phase);
        await(()->systemPromptVisible(title),15000);
    }
    private void waitForHome()throws Exception{
        await(()->position(ROW,0)>0&&position(PRIMARY,0)>0
            &&position(PRIMARY,0)<position(ROW,0),15000);
    }
    private void lockWalletForBiometricCheck()throws Exception{
        step("lock disposable wallet");
        runOnMainSync(()->callActivityOnPause(app));
        drain();
        await(()->field(surface,"data")==null,8000);
        runOnMainSync(()->callActivityOnResume(app));
        drain();
        await(()->position(PRIMARY,0)>0&&position(SECONDARY,0)>0&&position(ROW,0)>0,12000);
    }
    private void biometricScenario()throws Exception{
        File enrollment=new File(getTargetContext().getNoBackupFilesDir(),network+"/biometric.wallet");
        check(!enrollment.exists());
        step("open account security settings");
        tapTab(4);
        await(()->position(ROW,0)>0,10000);
        tap(ROW,0);
        await(()->position(ROW,0)>0,10000);
        tap(ROW,0);
        enter(PASSWORD);
        // The host responds to this status with the emulator's enrolled
        // fingerprint. That exercises the OS CryptoObject callback; the test
        // never fabricates an authentication result or reads the grant bytes.
        waitForSystemPrompt("Enable wallet actions",
            "system biometric enrollment: authenticate with emulator fingerprint id 1");
        await(()->enrollment.isFile()&&enrollment.length()>0,60000);
        await(()->!systemPromptVisible("Enable wallet actions"),15000);
        check(enrollment.isFile()&&enrollment.length()>0);

        lockWalletForBiometricCheck();
        tap(SECONDARY,0);
        waitForSystemPrompt("Unlock Harbor",
            "system biometric unlock: authenticate with emulator fingerprint id 1");
        await(()->!systemPromptVisible("Unlock Harbor"),60000);
        waitForHome();
        check(enrollment.isFile()&&enrollment.length()>0);

        lockWalletForBiometricCheck();
        tap(SECONDARY,0);
        waitForSystemPrompt("Unlock Harbor","system biometric unlock cancellation and manual fallback");
        step("cancel system prompt without reading wallet data");
        check(getUiAutomation().performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK));
        await(()->!systemPromptVisible("Unlock Harbor"),15000);
        await(()->position(PRIMARY,0)>0&&position(SECONDARY,0)>0&&position(ROW,0)>0,12000);
        step("manual wallet-password fallback after biometric cancellation");
        tap(PRIMARY,0);
        enter(PASSWORD);
        waitForHome();
        check(enrollment.isFile()&&enrollment.length()>0);
    }
    private void scanFixture()throws Exception{
        step("open send tab");
        drain();
        runOnMainSync(()->{
            float y=surface.getHeight()-36*app.getResources().getDisplayMetrics().density;
            float x=surface.getWidth()/2f;
            long now=SystemClock.uptimeMillis();
            MotionEvent down=MotionEvent.obtain(now,now,MotionEvent.ACTION_DOWN,x,y,0);
            MotionEvent up=MotionEvent.obtain(now,now+60,MotionEvent.ACTION_UP,x,y,0);
            surface.dispatchTouchEvent(down);surface.dispatchTouchEvent(up);
            down.recycle();up.recycle();
        });
        drain();
        // Use the visible Scan payment row as the Send-page sentinel. The
        // import-PSBT row is conditional and is not guaranteed to be visible
        // on an empty test wallet.
        await(()->position(ROW,1)>0,12000);
        step("Camera2 imagefile");
        tap(ROW,1);
        await(()->field(app,"camera")!=null,6000);
        step("decode camera fixture");
        await(()->{
            Object lens=field(app,"camera");
            if(lens==null)return true;
            Object bitmap=field(lens,"bitmap");
            if(bitmap instanceof Bitmap)
                fixturePreviewDiagnostic=cameraDiagnostic();
            return false;
        },30000);
        drain();
        step("camera preview diagnostic: "+fixturePreviewDiagnostic);
        step("verify public BIP21 recipient");
        tap(ROW,0);
        await(()->field(app,"dialog")!=null,6000);
        String[] recipientStatus={"missing-editor"};
        runOnMainSync(()->{
            AlertDialog d=(AlertDialog)field(app,"dialog");
            EditText e=editor(d.getWindow().getDecorView());
            if(e!=null){
                CharSequence text=e.getText();
                recipientStatus[0]=text==null||text.length()==0?"empty"
                    :expectedAddress.contentEquals(text)?"exact-address"
                    :text.toString().startsWith("bitcoin:")?"uri-retained":"different-value";
            }
            d.cancel();
        });
        step("BIP21 prefill status: "+recipientStatus[0]);
        if("empty".equals(recipientStatus[0])){
            step("manual recipient dialog prefill control");
            tap(ROW,0);
            enter(expectedAddress);
            tap(ROW,0);
            await(()->field(app,"dialog")!=null,6000);
            String[] manualStatus={"missing-editor"};
            runOnMainSync(()->{
                AlertDialog d=(AlertDialog)field(app,"dialog");
                EditText e=editor(d.getWindow().getDecorView());
                if(e!=null){
                    manualStatus[0]=expectedAddress.contentEquals(e.getText())
                        ?"exact-address":e.getText().length()==0?"empty":"different-value";
                }
                d.cancel();
            });
            step("manual recipient prefill control: "+manualStatus[0]);
        }
        check("exact-address".equals(recipientStatus[0]));
        if(!expectedAmountSats.isEmpty()){
            step("verify scanned BIP21 amount");
            tap(ROW,2);
            await(()->field(app,"dialog")!=null,6000);
            String[] amountStatus={"missing-editor"};
            runOnMainSync(()->{
                AlertDialog d=(AlertDialog)field(app,"dialog");
                EditText e=editor(d.getWindow().getDecorView());
                if(e!=null)amountStatus[0]=expectedAmountSats.contentEquals(e.getText())
                    ?"exact-satoshis":e.getText().toString();
                d.cancel();
            });
            step("BIP21 amount prefill status: "+amountStatus[0]);
            check("exact-satoshis".equals(amountStatus[0]));
        }
        drain();
    }
    private void launchWallet(){
        step("launch");
        String activity="regtest".equals(network)?"RegtestActivity":"Testnet4Activity";
        Intent intent=new Intent(Intent.ACTION_MAIN).setClassName("org.harbor.wallet","org.harbor.testnet."+activity)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TASK);
        app=startActivitySync(intent);
        surface=(View)field(app,"surface");
        renderer=(Handler)field(app,"render");
        check((app.getWindow().getAttributes().flags&WindowManager.LayoutParams.FLAG_SECURE)!=0);
    }
    private void setupWallet()throws Exception{
        step("restore");
        tap(ROW,1);
        // The Restore screen now places BIP84 account selection before the
        // recovery-phrase row. Select the phrase row instead of the index.
        tap(ROW,1);
        step("public BIP39 vector");
        enter(FIXTURE);
        enter("");
        step("manual password option");
        await(()->position(PRIMARY,0)>0&&position(SECONDARY,0)>0,10000);
        step("wipe setup frame");
        // Rust requests immediate wiping of the reusable JNI pixel buffer for
        // setup and seed pages. The generated password is never exported.
        await(()->{
            int[] pixels=(int[])field(surface,"data");
            if(pixels==null)return false;
            for(int px:pixels)if(px!=0)return false;
            return true;
        },5000);
        step("choose own test password");
        tap(SECONDARY,0);
        step("new password");
        enter(PASSWORD);
        step("confirm password");
        enter(PASSWORD);
        step("encrypted wallet persisted");
        check(wallet.isFile()&&wallet.length()>136);
        step("unlocked home");
        await(()->position(ROW,0)>0&&position(PRIMARY,0)>0&&position(PRIMARY,0)<position(ROW,0),15000);
        if(camera)scanFixture();
        check(!new File(getTargetContext().getNoBackupFilesDir(),"arti").exists());
    }
    private void scanWalletPasswordQr(boolean expectedUnlock)throws Exception{
        step(expectedUnlock?"scan canonical wallet-password QR":"reject wrong-wallet QR");
        await(()->position(PRIMARY,0)>0&&position(ROW,0)>0,12000);
        tap(ROW,0);
        await(()->field(app,"camera")!=null,6000);
        await(()->field(app,"camera")==null,30000);
        drain();
        if(expectedUnlock){
            step("canonical QR unlocked wallet");
            await(()->position(ROW,0)>0&&position(PRIMARY,0)>0&&position(PRIMARY,0)<position(ROW,0),15000);
        }else{
            step("wrong QR retained manual entry");
            await(()->position(PRIMARY,0)>0&&position(ROW,0)>0,12000);
            tap(PRIMARY,0);
            enter(PASSWORD);
            await(()->position(ROW,0)>0&&position(PRIMARY,0)>0&&position(PRIMARY,0)<position(ROW,0),15000);
        }
        check(wallet.isFile());
    }
    private String cameraDiagnostic(){
        try{
            Object lens=field(app,"camera");
            if(lens==null)return "closed";
            long lastFrame=(Long)field(lens,"lastFrame");
            Object bitmap=field(lens,"bitmap");
            if(!(bitmap instanceof Bitmap))return "open,last_frame_ms="+lastFrame+",preview_bitmap=false";
            Bitmap preview=(Bitmap)bitmap;
            boolean fixtureSaved="fixture".equals(cameraMode)&&saveSyntheticCameraPreview(preview);
            int width=preview.getWidth(),height=preview.getHeight();
            int min=255,max=0,bright=0,transitions=0;
            int[] previous=new int[32];
            for(int gy=0;gy<24;gy++){
                int[] current=new int[32];
                int y=Math.min(height-1,gy*height/24);
                for(int gx=0;gx<32;gx++){
                    int x=Math.min(width-1,gx*width/32);
                    int luma=preview.getPixel(x,y)&255;
                    int bit=luma>=128?1:0;
                    current[gx]=bit;
                    min=Math.min(min,luma);max=Math.max(max,luma);bright+=bit;
                    if(gx>0&&bit!=current[gx-1])transitions++;
                    if(gy>0&&bit!=previous[gx])transitions++;
                }
                previous=current;
            }
            return "open,last_frame_ms="+lastFrame+",preview="+width+"x"+height
                +",sample_luma="+min+".."+max+",bright="+bright+"/768,transitions="+transitions
                +",fixture_saved="+fixtureSaved;
        }catch(Throwable failure){
            return "unavailable";
        }
    }
    // Test-only capture of the public, synthetic BIP21 fixture preview. This
    // is never compiled into Harbor and never runs in a password-QR scenario.
    private boolean saveSyntheticCameraPreview(Bitmap preview){
        try{
            int width=preview.getWidth(),height=preview.getHeight();
            int[] pixels=new int[width*height];
            byte[] luma=new byte[width*height];
            preview.getPixels(pixels,0,width,0,0,width,height);
            for(int i=0;i<pixels.length;i++){
                int color=pixels[i];
                int red=(color>>16)&255,green=(color>>8)&255,blue=color&255;
                luma[i]=(byte)((77*red+150*green+29*blue)>>8);
            }
            File output=new File(getTargetContext().getFilesDir(),"camera-preview-fixture.gray");
            try(FileOutputStream stream=new FileOutputStream(output)){stream.write(luma);}
            return output.isFile()&&output.length()==luma.length;
        }catch(Throwable ignored){return false;}
    }
    private static EditText editor(View v){
        if(v instanceof EditText)return (EditText)v;
        if(v instanceof ViewGroup){
            ViewGroup group=(ViewGroup)v;
            for(int i=0;i<group.getChildCount();i++){
                EditText e=editor(group.getChildAt(i));
                if(e!=null)return e;
            }
        }
        return null;
    }
    private void enter(String value)throws Exception{
        await(()->field(app,"dialog")!=null,10000);
        runOnMainSync(()->{
            AlertDialog d=(AlertDialog)field(app,"dialog");
            check((d.getWindow().getAttributes().flags&WindowManager.LayoutParams.FLAG_SECURE)!=0);
            EditText e=editor(d.getWindow().getDecorView());
            check(e!=null&&!e.isSaveEnabled());
            e.setText(value);
            d.getButton(AlertDialog.BUTTON_POSITIVE).performClick();
        });
        drain();
    }
    @Override public void onStart(){
        Bundle report=new Bundle();
        try{
            check(permitted&&(Build.HARDWARE.contains("ranchu")||Build.HARDWARE.contains("goldfish")));
            // The unified package isolates each network below no_backup/<network>.
            File root=new File(getTargetContext().getNoBackupFilesDir(),network);
            wallet=new File(root,"harbor.wallet");
            if("setup".equals(scenario)){
                check(!wallet.exists()&&!new File(root,"biometric.grant").exists());
                launchWallet();
                setupWallet();
                step("pause and resume");
                runOnMainSync(()->callActivityOnPause(app));
                drain();
                await(()->field(surface,"data")==null,8000);
                runOnMainSync(()->callActivityOnResume(app));
                drain();
                step("locked after pause");
                tap(PRIMARY,0);
                enter("wrong disposable password");
                // The locked page keeps its password-QR row visible after a
                // rejected password. The home page has no primary unlock
                // control, so its continued presence is the lock assertion.
                await(()->position(PRIMARY,0)>0&&position(ROW,0)>0,12000);
                step("correct password");
                tap(PRIMARY,0);
                enter(PASSWORD);
                await(()->position(ROW,0)>0&&position(PRIMARY,0)>0&&position(PRIMARY,0)<position(ROW,0),12000);
                step("no automatic network access");
                check(!new File(root,"arti").exists());
            }else if("biometric".equals(scenario)){
                check(!wallet.exists()&&!new File(root,"biometric.grant").exists());
                check(!new File(root,"biometric.wallet").exists());
                launchWallet();
                setupWallet();
                biometricScenario();
            }else if("wallet-password-qr-good".equals(scenario)||"wallet-password-qr-wrong".equals(scenario)){
                check(wallet.isFile()&&wallet.length()>136);
                check("password".equals(cameraMode));
                launchWallet();
                // Recreate the screen-off path even when the activity process
                // already held the synthetic wallet from a previous QA run.
                runOnMainSync(()->callActivityOnPause(app));
                runOnMainSync(()->callActivityOnResume(app));
                drain();
                scanWalletPasswordQr("wallet-password-qr-good".equals(scenario));
            }else{
                throw new AssertionError("unknown scenario: "+scenario);
            }
            report.putString("result","PASS");
            finish(Activity.RESULT_OK,report);
        }catch(Throwable failure){
            StackTraceElement[] trace=failure.getStackTrace();
            String location=trace.length==0?"unknown":trace[0].getClassName()+"."+trace[0].getMethodName()+":"+trace[0].getLineNumber();
            if(trace.length>1)location+=" <- "+trace[1].getMethodName()+":"+trace[1].getLineNumber();
            String detail=String.valueOf(failure);
            if(failure.getCause()!=null)detail+=" caused by "+failure.getCause();
            report.putString("result","FAIL at "+phase+" ("+detail+", "+location+")");
            try{
                report.putString("button_bands","primary0="+position(PRIMARY,0)+",secondary0="+position(SECONDARY,0)+",row0="+position(ROW,0));
            }catch(Throwable ignored){}
            if(cameraMode.equals("password")||cameraMode.equals("fixture"))
                report.putString("camera_diagnostic",cameraDiagnostic());
            if(cameraMode.equals("fixture"))
                report.putString("camera_preview_diagnostic",fixturePreviewDiagnostic);
            finish(Activity.RESULT_CANCELED,report);
        }
    }
}

package org.harbor.testnet.qa;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Instrumentation;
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
import android.widget.EditText;
import java.io.File;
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
    private String scenario="setup", cameraMode="";
    @Override public void onCreate(Bundle args){
        super.onCreate(args);
        permitted=args!=null&&args.getString("empty_avd","").equals("confirmed");
        cameraMode=args==null?"":args.getString("camera","");
        camera="fixture".equals(cameraMode);
        if(args!=null)scenario=args.getString("scenario","setup");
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
        try{
            Field f=obj.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return f.get(obj);
        }catch(ReflectiveOperationException e){throw new AssertionError(e);}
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
        await(()->position(ROW,6)>0,12000);
        step("Camera2 imagefile");
        tap(ROW,1);
        await(()->field(app,"camera")!=null,6000);
        step("decode camera fixture");
        await(()->field(app,"camera")==null,30000);
        drain();
        step("verify public BIP21 recipient");
        tap(ROW,0);
        await(()->field(app,"dialog")!=null,6000);
        runOnMainSync(()->{
            AlertDialog d=(AlertDialog)field(app,"dialog");
            EditText e=editor(d.getWindow().getDecorView());
            check(e!=null&&"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".contentEquals(e.getText()));
            d.cancel();
        });
        drain();
    }
    private void launchWallet(){
        step("launch");
        Intent intent=new Intent(Intent.ACTION_MAIN).setClassName("org.harbor.wallet","org.harbor.testnet.Testnet4Activity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TASK);
        app=startActivitySync(intent);
        surface=(View)field(app,"surface");
        renderer=(Handler)field(app,"render");
        check((app.getWindow().getAttributes().flags&WindowManager.LayoutParams.FLAG_SECURE)!=0);
    }
    private void setupWallet()throws Exception{
        step("restore");
        tap(ROW,1);
        tap(ROW,0);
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
            File root=getTargetContext().getNoBackupFilesDir();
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
                await(()->position(PRIMARY,0)>0&&position(ROW,0)<0,12000);
                step("correct password");
                tap(PRIMARY,0);
                enter(PASSWORD);
                await(()->position(ROW,0)>0&&position(PRIMARY,0)>0&&position(PRIMARY,0)<position(ROW,0),12000);
                step("no automatic network access");
                check(!new File(root,"arti").exists());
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
            report.putString("result","FAIL at "+phase+" ("+failure.getClass().getSimpleName()+")");
            finish(Activity.RESULT_CANCELED,report);
        }
    }
}
